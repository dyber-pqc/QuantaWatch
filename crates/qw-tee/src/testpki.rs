//! Test-only PKI: a minimal DER certificate builder, plus generators for
//! self-made Nitro attestation documents and SEV-SNP reports. The test roots
//! stand in for the AWS / AMD roots and are injected through the verifiers'
//! trust parameters; everything else runs the production code paths.

use ciborium::value::Value;
use p384::ecdsa::signature::{RandomizedSigner, Signer};
use rand_core::OsRng;
use rsa::traits::PublicKeyParts;
use sha2::Sha384;

pub mod der {
    fn len(n: usize) -> Vec<u8> {
        if n < 0x80 {
            vec![n as u8]
        } else {
            let b = (n as u32).to_be_bytes();
            let s = b.iter().position(|x| *x != 0).unwrap_or(3);
            let mut out = vec![0x80 | (4 - s) as u8];
            out.extend_from_slice(&b[s..]);
            out
        }
    }
    pub fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        out.extend(len(c.len()));
        out.extend_from_slice(c);
        out
    }
    pub fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &items.concat())
    }
    pub fn set(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x31, &items.concat())
    }
    pub fn uint(b: &[u8]) -> Vec<u8> {
        let s = b.iter().position(|x| *x != 0).unwrap_or(b.len() - 1);
        let mut c = b[s..].to_vec();
        if c[0] & 0x80 != 0 {
            c.insert(0, 0);
        }
        tlv(0x02, &c)
    }
    pub fn int(v: u64) -> Vec<u8> {
        uint(&v.to_be_bytes())
    }
    pub fn oid(s: &str) -> Vec<u8> {
        let p: Vec<u64> = s.split('.').map(|x| x.parse().unwrap()).collect();
        let mut c = vec![(p[0] * 40 + p[1]) as u8];
        for &v in &p[2..] {
            let mut tmp = vec![(v & 0x7f) as u8];
            let mut v = v >> 7;
            while v > 0 {
                tmp.push(0x80 | (v & 0x7f) as u8);
                v >>= 7;
            }
            tmp.reverse();
            c.extend(tmp);
        }
        tlv(0x06, &c)
    }
    pub fn bits(b: &[u8]) -> Vec<u8> {
        let mut c = vec![0];
        c.extend_from_slice(b);
        tlv(0x03, &c)
    }
    pub fn octets(b: &[u8]) -> Vec<u8> {
        tlv(0x04, b)
    }
    pub fn null() -> Vec<u8> {
        vec![0x05, 0x00]
    }
    pub fn boolean(v: bool) -> Vec<u8> {
        tlv(0x01, &[if v { 0xff } else { 0 }])
    }
    pub fn explicit(n: u8, c: &[u8]) -> Vec<u8> {
        tlv(0xa0 | n, c)
    }
    /// GeneralizedTime from UNIX seconds.
    pub fn time(t: i64) -> Vec<u8> {
        let days = t.div_euclid(86400);
        let secs = t.rem_euclid(86400);
        // Howard Hinnant's civil_from_days.
        let z = days + 719468;
        let era = z.div_euclid(146097);
        let doe = z - era * 146097;
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
        let s = format!(
            "{y:04}{m:02}{d:02}{:02}{:02}{:02}Z",
            secs / 3600,
            secs / 60 % 60,
            secs % 60
        );
        tlv(0x18, s.as_bytes())
    }
}

/// A test signing key: P-384 ECDSA (Nitro PKI, VCEK) or RSA (AMD ARK/ASK).
pub enum TestKey {
    Ec(p384::ecdsa::SigningKey),
    Rsa(Box<rsa::RsaPrivateKey>),
}

impl TestKey {
    pub fn ec() -> Self {
        TestKey::Ec(p384::ecdsa::SigningKey::random(&mut OsRng))
    }
    pub fn spki(&self) -> Vec<u8> {
        match self {
            TestKey::Ec(k) => {
                let pt = k.verifying_key().to_encoded_point(false);
                der::seq(&[
                    der::seq(&[der::oid("1.2.840.10045.2.1"), der::oid("1.3.132.0.34")]),
                    der::bits(pt.as_bytes()),
                ])
            }
            TestKey::Rsa(k) => {
                let pk = der::seq(&[
                    der::uint(&k.n().to_bytes_be()),
                    der::uint(&k.e().to_bytes_be()),
                ]);
                der::seq(&[
                    der::seq(&[der::oid("1.2.840.113549.1.1.1"), der::null()]),
                    der::bits(&pk),
                ])
            }
        }
    }
    fn sig_alg(&self) -> Vec<u8> {
        match self {
            TestKey::Ec(_) => der::seq(&[der::oid("1.2.840.10045.4.3.3")]),
            TestKey::Rsa(_) => {
                let sha384 = der::seq(&[der::oid("2.16.840.1.101.3.4.2.2")]);
                der::seq(&[
                    der::oid("1.2.840.113549.1.1.10"),
                    der::seq(&[
                        der::explicit(0, &sha384),
                        der::explicit(
                            1,
                            &der::seq(&[der::oid("1.2.840.113549.1.1.8"), sha384.clone()]),
                        ),
                        der::explicit(2, &der::int(48)),
                    ]),
                ])
            }
        }
    }
    fn sign_tbs(&self, tbs: &[u8]) -> Vec<u8> {
        match self {
            TestKey::Ec(k) => {
                let s: p384::ecdsa::Signature = k.sign(tbs);
                s.to_der().as_bytes().to_vec()
            }
            TestKey::Rsa(k) => {
                let sk = rsa::pss::BlindedSigningKey::<Sha384>::new((**k).clone());
                let s = sk.sign_with_rng(&mut OsRng, tbs);
                use rsa::signature::SignatureEncoding;
                s.to_vec()
            }
        }
    }
    pub fn ec_key(&self) -> &p384::ecdsa::SigningKey {
        match self {
            TestKey::Ec(k) => k,
            TestKey::Rsa(_) => panic!("not an EC key"),
        }
    }
}

/// What to put in a test certificate.
pub struct Spec<'a> {
    pub subject: &'a str,
    pub issuer: &'a str,
    pub not_before: i64,
    pub not_after: i64,
    pub ca: bool,
    /// Extra extensions: (OID, DER extnValue contents).
    pub extensions: Vec<(&'a str, Vec<u8>)>,
}

impl<'a> Spec<'a> {
    pub fn new(subject: &'a str, issuer: &'a str, ca: bool) -> Self {
        Self {
            subject,
            issuer,
            not_before: 1_600_000_000,
            not_after: 4_000_000_000,
            ca,
            extensions: Vec::new(),
        }
    }
}

fn name(cn: &str) -> Vec<u8> {
    der::seq(&[der::set(&[der::seq(&[
        der::oid("2.5.4.3"),
        der::tlv(0x0c, cn.as_bytes()),
    ])])])
}

/// Issue a certificate for `subject_spki`, signed by `issuer`.
pub fn issue(spec: &Spec, subject_spki: &[u8], issuer: &TestKey) -> Vec<u8> {
    let mut exts = vec![der::seq(&[
        der::oid("2.5.29.19"),
        der::boolean(true),
        der::octets(&der::seq(&if spec.ca {
            vec![der::boolean(true)]
        } else {
            vec![]
        })),
    ])];
    for (oid, val) in &spec.extensions {
        exts.push(der::seq(&[der::oid(oid), der::octets(val)]));
    }
    let tbs = der::seq(&[
        der::explicit(0, &der::int(2)),
        der::int(rand_serial()),
        issuer.sig_alg(),
        name(spec.issuer),
        der::seq(&[der::time(spec.not_before), der::time(spec.not_after)]),
        name(spec.subject),
        subject_spki.to_vec(),
        der::explicit(3, &der::seq(&exts)),
    ]);
    let sig = issuer.sign_tbs(&tbs);
    der::seq(&[tbs, issuer.sig_alg(), der::bits(&sig)])
}

fn rand_serial() -> u64 {
    use rand_core::RngCore;
    OsRng.next_u64() >> 1 | 1
}

// ---------------------------------------------------------------------------
// Nitro fixtures
// ---------------------------------------------------------------------------

pub struct NitroPki {
    pub root: Vec<u8>,
    pub inter: Vec<u8>,
    pub leaf: Vec<u8>,
    pub leaf_key: TestKey,
}

pub fn nitro_pki() -> NitroPki {
    let root_k = TestKey::ec();
    let inter_k = TestKey::ec();
    let leaf_k = TestKey::ec();
    let root = issue(
        &Spec::new("test-nitro-root", "test-nitro-root", true),
        &root_k.spki(),
        &root_k,
    );
    let inter = issue(
        &Spec::new("test-nitro-zonal", "test-nitro-root", true),
        &inter_k.spki(),
        &root_k,
    );
    let leaf = issue(
        &Spec::new("test-nitro-enclave", "test-nitro-zonal", false),
        &leaf_k.spki(),
        &inter_k,
    );
    NitroPki {
        root,
        inter,
        leaf,
        leaf_key: leaf_k,
    }
}

/// Document fields a test wants to vary.
pub struct DocSpec {
    pub timestamp_ms: u64,
    pub nonce: Option<Vec<u8>>,
    pub user_data: Option<Vec<u8>>,
    pub pcr0: [u8; 48],
    pub cabundle: Vec<Vec<u8>>,
    pub certificate: Vec<u8>,
}

impl DocSpec {
    pub fn new(pki: &NitroPki, nonce: &[u8]) -> Self {
        Self {
            timestamp_ms: 1_800_000_000_000,
            nonce: Some(nonce.to_vec()),
            user_data: Some(nonce.to_vec()),
            pcr0: [0x11; 48],
            cabundle: vec![pki.root.clone(), pki.inter.clone()],
            certificate: pki.leaf.clone(),
        }
    }
}

pub fn nitro_payload(d: &DocSpec) -> Vec<u8> {
    let opt = |b: &Option<Vec<u8>>| b.clone().map(Value::Bytes).unwrap_or(Value::Null);
    let pcrs = (0..16u8)
        .map(|i| {
            let v = if i == 0 { d.pcr0.to_vec() } else { vec![i; 48] };
            (Value::Integer(i.into()), Value::Bytes(v))
        })
        .collect();
    let v = Value::Map(vec![
        (
            Value::Text("module_id".into()),
            Value::Text("i-0test-enc0123456789".into()),
        ),
        (Value::Text("digest".into()), Value::Text("SHA384".into())),
        (
            Value::Text("timestamp".into()),
            Value::Integer(d.timestamp_ms.into()),
        ),
        (Value::Text("pcrs".into()), Value::Map(pcrs)),
        (
            Value::Text("certificate".into()),
            Value::Bytes(d.certificate.clone()),
        ),
        (
            Value::Text("cabundle".into()),
            Value::Array(d.cabundle.iter().cloned().map(Value::Bytes).collect()),
        ),
        (Value::Text("public_key".into()), Value::Null),
        (Value::Text("user_data".into()), opt(&d.user_data)),
        (Value::Text("nonce".into()), opt(&d.nonce)),
    ]);
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    out
}

pub fn protected_es384() -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(
        &Value::Map(vec![(
            Value::Integer(1.into()),
            Value::Integer((-35).into()),
        )]),
        &mut out,
    )
    .unwrap();
    out
}

/// Sign `payload` into a tag-18 COSE_Sign1 document.
pub fn cose_sign1(protected: &[u8], payload: &[u8], key: &p384::ecdsa::SigningKey) -> Vec<u8> {
    let sig: p384::ecdsa::Signature = key.sign(&crate::nitro::sig_structure(protected, payload));
    let v = Value::Tag(
        18,
        Box::new(Value::Array(vec![
            Value::Bytes(protected.to_vec()),
            Value::Map(vec![]),
            Value::Bytes(payload.to_vec()),
            Value::Bytes(sig.to_bytes().to_vec()),
        ])),
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    out
}

pub fn nitro_document(pki: &NitroPki, d: &DocSpec) -> Vec<u8> {
    cose_sign1(&protected_es384(), &nitro_payload(d), pki.leaf_key.ec_key())
}

// ---------------------------------------------------------------------------
// SEV-SNP fixtures
// ---------------------------------------------------------------------------

pub const OID_BL: &str = "1.3.6.1.4.1.3704.1.3.1";
pub const OID_TEE: &str = "1.3.6.1.4.1.3704.1.3.2";
pub const OID_SNP: &str = "1.3.6.1.4.1.3704.1.3.3";
pub const OID_UCODE: &str = "1.3.6.1.4.1.3704.1.3.8";
pub const OID_HWID: &str = "1.3.6.1.4.1.3704.1.4";

pub const CHIP_ID: [u8; 64] = [0xC1; 64];
/// TCB: bootloader 3, tee 0, snp 8, microcode 115.
pub const TCB: u64 = u64::from_le_bytes([3, 0, 0, 0, 0, 0, 8, 115]);

pub struct AmdPki {
    pub ark: Vec<u8>,
    pub ask: Vec<u8>,
    pub vcek: Vec<u8>,
    pub vcek_key: TestKey,
}

/// The two RSA keys (ARK, ASK) are generated once per test run: RSA key
/// generation is slow in debug builds.
fn rsa_keys() -> &'static (rsa::RsaPrivateKey, rsa::RsaPrivateKey) {
    static K: std::sync::OnceLock<(rsa::RsaPrivateKey, rsa::RsaPrivateKey)> =
        std::sync::OnceLock::new();
    K.get_or_init(|| {
        (
            rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap(),
            rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap(),
        )
    })
}

pub fn vcek_extensions(chip_id: &[u8; 64], tcb: u64) -> Vec<(&'static str, Vec<u8>)> {
    let t = super::sev::TcbVersion::from_raw(tcb);
    vec![
        (OID_BL, der::int(t.boot_loader as u64)),
        (OID_TEE, der::int(t.tee as u64)),
        (OID_SNP, der::int(t.snp as u64)),
        (OID_UCODE, der::int(t.microcode as u64)),
        (OID_HWID, chip_id.to_vec()),
    ]
}

/// A test ARK -> ASK -> VCEK hierarchy with the same shape (RSA-PSS/SHA-384
/// CAs, P-384 VCEK with hwID and TCB extensions) as AMD's.
pub fn amd_pki_with(vcek_ext: Vec<(&'static str, Vec<u8>)>) -> AmdPki {
    let (ark_k, ask_k) = rsa_keys();
    let ark_k = TestKey::Rsa(Box::new(ark_k.clone()));
    let ask_k = TestKey::Rsa(Box::new(ask_k.clone()));
    let vcek_k = TestKey::ec();
    let ark = issue(
        &Spec::new("ARK-Test", "ARK-Test", true),
        &ark_k.spki(),
        &ark_k,
    );
    let ask = issue(
        &Spec::new("SEV-Test", "ARK-Test", true),
        &ask_k.spki(),
        &ark_k,
    );
    let mut vs = Spec::new("SEV-VCEK", "SEV-Test", false);
    vs.extensions = vcek_ext;
    let vcek = issue(&vs, &vcek_k.spki(), &ask_k);
    AmdPki {
        ark,
        ask,
        vcek,
        vcek_key: vcek_k,
    }
}

pub fn amd_pki() -> AmdPki {
    amd_pki_with(vcek_extensions(&CHIP_ID, TCB))
}

/// Build a version-3 report (unsigned) with the given REPORT_DATA.
pub fn snp_report_body(report_data: &[u8; 64]) -> Vec<u8> {
    let mut r = vec![0u8; super::sev::REPORT_LEN];
    r[0x00..0x04].copy_from_slice(&3u32.to_le_bytes()); // version
    r[0x04..0x08].copy_from_slice(&1u32.to_le_bytes()); // guest svn
    r[0x08..0x10].copy_from_slice(&0x3_0000u64.to_le_bytes()); // policy: SMT, rsvd bit 17
    r[0x34..0x38].copy_from_slice(&1u32.to_le_bytes()); // ECDSA P-384 / SHA-384
    r[0x38..0x40].copy_from_slice(&TCB.to_le_bytes()); // current tcb
    r[0x50..0x90].copy_from_slice(report_data);
    r[0x90..0xC0].copy_from_slice(&[0x5A; 48]); // measurement
    r[0x180..0x188].copy_from_slice(&TCB.to_le_bytes()); // reported tcb
    r[0x1A0..0x1E0].copy_from_slice(&CHIP_ID);
    r[0x1E0..0x1E8].copy_from_slice(&TCB.to_le_bytes()); // committed tcb
    r[0x1E8] = 21; // build
    r[0x1E9] = 55; // minor
    r[0x1EA] = 1; // major
    r[0x1F0..0x1F8].copy_from_slice(&TCB.to_le_bytes()); // launch tcb
    r
}

/// Sign bytes 0..0x2A0 and write R/S in the ABI's little-endian layout.
pub fn sign_report(r: &mut [u8], key: &p384::ecdsa::SigningKey) {
    let sig: p384::ecdsa::Signature = key.sign(&r[..super::sev::SIGNED_LEN]);
    let (rr, ss) = sig.split_bytes();
    let mut rl = rr.to_vec();
    rl.reverse();
    let mut sl = ss.to_vec();
    sl.reverse();
    r[0x2A0..0x2A0 + 72].fill(0);
    r[0x2A0..0x2A0 + 48].copy_from_slice(&rl);
    r[0x2E8..0x2E8 + 72].fill(0);
    r[0x2E8..0x2E8 + 48].copy_from_slice(&sl);
}

pub fn padded(d: &[u8; 32]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(d);
    out
}

pub fn snp_report(pki: &AmdPki, report_data: &[u8; 64]) -> Vec<u8> {
    let mut r = snp_report_body(report_data);
    sign_report(&mut r, pki.vcek_key.ec_key());
    r
}

pub fn sha256(b: &[u8]) -> [u8; 32] {
    crate::x509::sha256(b)
}

/// The cached test ASK key (to issue variant VCEKs under the same ASK).
pub fn cached_ask_key() -> rsa::RsaPrivateKey {
    rsa_keys().1.clone()
}
