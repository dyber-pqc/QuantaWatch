//! Test-only PKI: a minimal DER certificate builder, plus generators for
//! self-made Nitro attestation documents, SEV-SNP reports and TDX quotes. The
//! test roots stand in for the AWS / AMD / Intel roots and are injected through the verifiers'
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

/// A test signing key: P-384 ECDSA (Nitro PKI, VCEK), P-256 ECDSA (Intel PCK
/// PKI) or RSA (AMD ARK/ASK).
pub enum TestKey {
    Ec(p384::ecdsa::SigningKey),
    P256(p256::ecdsa::SigningKey),
    Rsa(Box<rsa::RsaPrivateKey>),
}

impl TestKey {
    pub fn ec() -> Self {
        TestKey::Ec(p384::ecdsa::SigningKey::random(&mut OsRng))
    }
    pub fn p256() -> Self {
        TestKey::P256(p256::ecdsa::SigningKey::random(&mut OsRng))
    }
    pub fn spki(&self) -> Vec<u8> {
        match self {
            TestKey::P256(k) => {
                let pt = k.verifying_key().to_encoded_point(false);
                der::seq(&[
                    der::seq(&[
                        der::oid("1.2.840.10045.2.1"),
                        der::oid("1.2.840.10045.3.1.7"),
                    ]),
                    der::bits(pt.as_bytes()),
                ])
            }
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
            TestKey::P256(_) => der::seq(&[der::oid("1.2.840.10045.4.3.2")]),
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
            TestKey::P256(k) => {
                let s: p256::ecdsa::Signature = k.sign(tbs);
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
            _ => panic!("not a P-384 key"),
        }
    }
    pub fn p256_key(&self) -> &p256::ecdsa::SigningKey {
        match self {
            TestKey::P256(k) => k,
            _ => panic!("not a P-256 key"),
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
    amd_pki_named("ARK-Test", "SEV-Test", vcek_ext)
}

/// [`amd_pki_with`] with chosen ARK / ASK names (e.g. `ARK-Turin` to make the
/// verifier treat the chain as Turin's).
pub fn amd_pki_named(ark_cn: &str, ask_cn: &str, vcek_ext: Vec<(&'static str, Vec<u8>)>) -> AmdPki {
    let (ark_k, ask_k) = rsa_keys();
    let ark_k = TestKey::Rsa(Box::new(ark_k.clone()));
    let ask_k = TestKey::Rsa(Box::new(ask_k.clone()));
    let vcek_k = TestKey::ec();
    let ark = issue(&Spec::new(ark_cn, ark_cn, true), &ark_k.spki(), &ark_k);
    let ask = issue(&Spec::new(ask_cn, ark_cn, true), &ask_k.spki(), &ark_k);
    let mut vs = Spec::new("SEV-VCEK", ask_cn, false);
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

// ---------------------------------------------------------------------------
// Intel TDX fixtures
// ---------------------------------------------------------------------------

/// FMSPC carried in the test PCK certificate's SGX extension.
pub const TDX_FMSPC: [u8; 6] = [0x00, 0x80, 0x6F, 0x05, 0x00, 0x00];
/// MRSIGNER of the stand-in Quoting Enclave.
pub const TEST_QE_MRSIGNER: [u8; 32] = [0x5E; 32];
pub const TDX_MRTD: [u8; 48] = [0x7D; 48];

pub struct IntelPki {
    pub root: Vec<u8>,
    pub inter: Vec<u8>,
    pub pck: Vec<u8>,
    /// The stand-in for the Intel SGX TCB Signing certificate.
    pub tcb_signer: Vec<u8>,
    pub root_key: TestKey,
    pub inter_key: TestKey,
    pub pck_key: TestKey,
    pub tcb_signer_key: TestKey,
}

/// SGX TCB component SVNs in the test PCK certificate.
pub const PCK_SGX_TCB: [u8; 16] = [4; 16];
/// PCESVN in the test PCK certificate.
pub const PCK_PCESVN: u16 = 11;
/// `TEE_TCB_SVN` of test quotes: TDX module SVN 3, major version 3, then 3s.
pub const TDX_TEE_TCB_SVN: [u8; 16] = [3; 16];
/// Subject CN of the test TCB signing certificate.
pub const TEST_TCB_SIGNER_CN: &str = "Test SGX TCB Signing";

/// Intel's SGX extension (`1.2.840.113741.1.13.1`) with PPID, TCB, PCE-ID,
/// FMSPC and SGX-type entries, in the shape Intel's PCK certificates use.
pub fn sgx_extension(fmspc: &[u8; 6]) -> Vec<u8> {
    sgx_extension_tcb(fmspc, &PCK_SGX_TCB, PCK_PCESVN)
}

/// [`sgx_extension`] with a chosen SGX TCB.
pub fn sgx_extension_tcb(fmspc: &[u8; 6], comps: &[u8; 16], pcesvn: u16) -> Vec<u8> {
    let entry = |oid: &str, v: Vec<u8>| der::seq(&[der::oid(oid), v]);
    let mut tcb: Vec<Vec<u8>> = comps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            entry(
                &format!("1.2.840.113741.1.13.1.2.{}", i + 1),
                der::int(*s as u64),
            )
        })
        .collect();
    tcb.push(entry("1.2.840.113741.1.13.1.2.17", der::int(pcesvn as u64)));
    tcb.push(entry("1.2.840.113741.1.13.1.2.18", der::octets(comps)));
    der::seq(&[
        entry("1.2.840.113741.1.13.1.1", der::octets(&[0x99; 16])),
        entry("1.2.840.113741.1.13.1.2", der::seq(&tcb)),
        entry("1.2.840.113741.1.13.1.3", der::octets(&[0x00, 0x00])),
        entry("1.2.840.113741.1.13.1.4", der::octets(fmspc)),
        entry("1.2.840.113741.1.13.1.5", der::tlv(0x0a, &[0])),
    ])
}

pub fn pck_spec() -> Spec<'static> {
    pck_spec_tcb(&PCK_SGX_TCB, PCK_PCESVN)
}

/// A PCK certificate spec with a chosen SGX TCB.
pub fn pck_spec_tcb(comps: &[u8; 16], pcesvn: u16) -> Spec<'static> {
    let mut s = Spec::new(
        "Test SGX PCK Certificate",
        "Test SGX PCK Platform CA",
        false,
    );
    s.extensions = vec![(
        "1.2.840.113741.1.13.1",
        sgx_extension_tcb(&TDX_FMSPC, comps, pcesvn),
    )];
    s
}

/// A test root -> PCK Platform CA -> PCK hierarchy with the shape of Intel's
/// (ECDSA P-256 / SHA-256 throughout, SGX extension on the PCK), plus a TCB
/// signing certificate issued by the root.
pub fn intel_pki() -> IntelPki {
    let root_k = TestKey::p256();
    let inter_k = TestKey::p256();
    let pck_k = TestKey::p256();
    let signer_k = TestKey::p256();
    let root = issue(
        &Spec::new("Test SGX Root CA", "Test SGX Root CA", true),
        &root_k.spki(),
        &root_k,
    );
    let inter = issue(
        &Spec::new("Test SGX PCK Platform CA", "Test SGX Root CA", true),
        &inter_k.spki(),
        &root_k,
    );
    let pck = issue(&pck_spec(), &pck_k.spki(), &inter_k);
    let tcb_signer = issue(
        &Spec::new(TEST_TCB_SIGNER_CN, "Test SGX Root CA", false),
        &signer_k.spki(),
        &root_k,
    );
    IntelPki {
        root,
        inter,
        pck,
        tcb_signer,
        root_key: root_k,
        inter_key: inter_k,
        pck_key: pck_k,
        tcb_signer_key: signer_k,
    }
}

/// The serial number of a DER certificate (big-endian, no leading zeros).
pub fn cert_serial(der: &[u8]) -> Vec<u8> {
    crate::x509::serial(&crate::x509::parse(der).expect("certificate"))
}

/// A v2 CRL issued by `issuer_cn`, signed by `key`, revoking `revoked`
/// (certificate DERs), with a CRL number extension.
pub fn crl(
    issuer_cn: &str,
    key: &TestKey,
    this_update: i64,
    next_update: i64,
    revoked: &[&[u8]],
) -> Vec<u8> {
    let mut items = vec![
        der::int(1),
        key.sig_alg(),
        name(issuer_cn),
        der::time(this_update),
        der::time(next_update),
    ];
    if !revoked.is_empty() {
        items.push(der::seq(
            &revoked
                .iter()
                .map(|c| der::seq(&[der::uint(&cert_serial(c)), der::time(this_update)]))
                .collect::<Vec<_>>(),
        ));
    }
    items.push(der::explicit(
        0,
        &der::seq(&[der::seq(&[
            der::oid("2.5.29.20"),
            der::octets(&der::int(7)),
        ])]),
    ));
    let tbs = der::seq(&items);
    let sig = key.sign_tbs(&tbs);
    der::seq(&[tbs, key.sig_alg(), der::bits(&sig)])
}

/// A KDS-style CRL from the cached test ARK key (issuer `ark_cn`).
pub fn amd_crl(ark_cn: &str, this_update: i64, next_update: i64, revoked: &[&[u8]]) -> Vec<u8> {
    let ark = TestKey::Rsa(Box::new(rsa_keys().0.clone()));
    crl(ark_cn, &ark, this_update, next_update, revoked)
}

fn ts(t: i64) -> String {
    crate::time::format_rfc3339(t)
}

/// A TDX TCB Info v3 body for [`TDX_FMSPC`] with a `TDX_03` module identity
/// and three platform levels: UpToDate (the test PCK's TCB),
/// SWHardeningNeeded and OutOfDate.
pub fn tdx_tcb_info_body(issue: i64, next_update: i64) -> serde_json::Value {
    let comps = |s: [u16; 16]| {
        s.iter()
            .map(|v| serde_json::json!({"svn": v, "category": "BIOS", "type": "test"}))
            .collect::<Vec<_>>()
    };
    let level = |sgx: u16, pce: u16, tdx: u16, status: &str, adv: &[&str]| {
        let mut t = [tdx; 16];
        t[0] = 0;
        t[1] = 0;
        serde_json::json!({
            "tcb": {
                "sgxtcbcomponents": comps([sgx; 16]),
                "pcesvn": pce,
                "tdxtcbcomponents": comps(t),
            },
            "tcbDate": "2026-01-01T00:00:00Z",
            "tcbStatus": status,
            "advisoryIDs": adv,
        })
    };
    let zeros48 = "00".repeat(48);
    serde_json::json!({
        "id": "TDX",
        "version": 3,
        "issueDate": ts(issue),
        "nextUpdate": ts(next_update),
        "fmspc": hex::encode_upper(TDX_FMSPC),
        "pceId": "0000",
        "tcbType": 0,
        "tcbEvaluationDataNumber": 20,
        "tdxModule": {
            "mrsigner": zeros48,
            "attributes": "0000000000000000",
            "attributesMask": "FFFFFFFFFFFFFFFF",
        },
        "tdxModuleIdentities": [{
            "id": "TDX_03",
            "mrsigner": zeros48,
            "attributes": "0000000000000000",
            "attributesMask": "FFFFFFFFFFFFFFFF",
            "tcbLevels": [
                {"tcb": {"isvsvn": 3}, "tcbDate": "2026-01-01T00:00:00Z", "tcbStatus": "UpToDate"},
                {"tcb": {"isvsvn": 1}, "tcbDate": "2025-01-01T00:00:00Z", "tcbStatus": "OutOfDate",
                 "advisoryIDs": ["INTEL-SA-TEST-MODULE"]},
            ],
        }],
        "tcbLevels": [
            level(4, 11, 3, "UpToDate", &[]),
            level(3, 11, 3, "SWHardeningNeeded", &["INTEL-SA-TEST-1"]),
            level(2, 10, 2, "OutOfDate", &["INTEL-SA-TEST-1", "INTEL-SA-TEST-2"]),
        ],
    })
}

/// A TD QE Identity v2 body for the stand-in QE (ISVSVN 4 is UpToDate, 2 is
/// OutOfDate).
pub fn tdx_qe_identity_body(issue: i64, next_update: i64) -> serde_json::Value {
    serde_json::json!({
        "id": "TD_QE",
        "version": 2,
        "issueDate": ts(issue),
        "nextUpdate": ts(next_update),
        "tcbEvaluationDataNumber": 20,
        "miscselect": "00000000",
        "miscselectMask": "FFFFFFFF",
        "attributes": "11000000000000000000000000000000",
        "attributesMask": "FBFFFFFFFFFFFFFF0000000000000000",
        "mrsigner": hex::encode_upper(TEST_QE_MRSIGNER),
        "isvprodid": 2,
        "tcbLevels": [
            {"tcb": {"isvsvn": 4}, "tcbDate": "2026-01-01T00:00:00Z", "tcbStatus": "UpToDate"},
            {"tcb": {"isvsvn": 2}, "tcbDate": "2025-01-01T00:00:00Z", "tcbStatus": "OutOfDate",
             "advisoryIDs": ["INTEL-SA-TEST-QE"]},
        ],
    })
}

/// `{"<member>":<body>,"signature":"<r||s hex>"}`, signed the way Intel PCS
/// signs TCB Info / QE Identity documents (ECDSA P-256 over the body bytes).
pub fn signed_doc(member: &str, body: &serde_json::Value, key: &TestKey) -> Vec<u8> {
    let b = serde_json::to_string(body).unwrap();
    let sig: p256::ecdsa::Signature = key.p256_key().sign(b.as_bytes());
    format!(
        "{{\"{member}\":{b},\"signature\":\"{}\"}}",
        hex::encode(sig.to_bytes())
    )
    .into_bytes()
}

/// Complete, fresh Intel collateral for `pki` around `at`: TCB Info, QE
/// Identity, TCB signing certificate, PCK CRL and Root CA CRL.
pub fn intel_collateral(pki: &IntelPki, at: i64) -> crate::collateral::Collateral {
    let (issue, next) = (at - 86_400, at + 29 * 86_400);
    crate::collateral::Collateral {
        tcb_infos: vec![signed_doc(
            "tcbInfo",
            &tdx_tcb_info_body(issue, next),
            &pki.tcb_signer_key,
        )],
        qe_identities: vec![signed_doc(
            "enclaveIdentity",
            &tdx_qe_identity_body(issue, next),
            &pki.tcb_signer_key,
        )],
        certs: vec![pki.tcb_signer.clone(), pki.root.clone()],
        crls: vec![
            crl("Test SGX PCK Platform CA", &pki.inter_key, issue, next, &[]),
            crl("Test SGX Root CA", &pki.root_key, issue, next, &[]),
        ],
    }
}
fn pem(der: &[u8]) -> String {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for c in der.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= c.len() {
                b64.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// A PEM chain as a quote's type-5 certification data carries it (leaf
/// first, NUL terminated).
pub fn pck_chain_pem(certs: &[&[u8]]) -> Vec<u8> {
    let mut out = certs
        .iter()
        .map(|c| pem(c))
        .collect::<String>()
        .into_bytes();
    out.push(0);
    out
}

/// Quote fields a test wants to vary.
pub struct QuoteSpec {
    /// 4, or 5 (with `body_type`).
    pub version: u16,
    /// v5 only: 2 = TD 1.0, 3 = TD 1.5.
    pub body_type: u16,
    pub report_data: [u8; 64],
    pub td_attributes: u64,
    pub qe_mrsigner: [u8; 32],
    pub qe_isv_prod_id: u16,
    pub qe_attributes: [u8; 16],
    pub qe_auth_data: Vec<u8>,
    /// Override the QE report's REPORT_DATA (default: the correct binding).
    pub qe_report_data: Option<[u8; 64]>,
    /// The type-5 certification data (default: PCK, intermediate, root).
    pub chain_pem: Option<Vec<u8>>,
    /// Type of the certification data nested in the QE report data.
    pub cert_data_type: u16,
    /// `TEE_TCB_SVN` in the TD report body.
    pub tee_tcb_svn: [u8; 16],
    /// The QE report's `ISVSVN`.
    pub qe_isv_svn: u16,
}

impl QuoteSpec {
    pub fn new(report_data: [u8; 64]) -> Self {
        let mut qe_attributes = [0u8; 16];
        qe_attributes[0] = 0x11; // INIT | PROVISIONKEY, as Intel's TD QE
        Self {
            version: 4,
            body_type: 2,
            report_data,
            td_attributes: crate::tdx::TD_ATTR_SEPT_VE_DISABLE,
            qe_mrsigner: TEST_QE_MRSIGNER,
            qe_isv_prod_id: crate::tdx::INTEL_TD_QE_ISV_PROD_ID,
            qe_attributes,
            qe_auth_data: (0u8..32).collect(),
            qe_report_data: None,
            chain_pem: None,
            cert_data_type: crate::tdx::CERT_DATA_PCK_CHAIN,
            tee_tcb_svn: TDX_TEE_TCB_SVN,
            qe_isv_svn: 4,
        }
    }
}

/// TD report body: TD 1.0, or TD 1.5 when `td15`.
pub fn td_body(spec: &QuoteSpec, td15: bool) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend(spec.tee_tcb_svn); // TEE_TCB_SVN
    b.extend([0x5C; 48]); // MRSEAM
    b.extend([0x00; 48]); // MRSIGNERSEAM (Intel's SEAM module: zero)
    b.extend(0u64.to_le_bytes()); // SEAMATTRIBUTES
    b.extend(spec.td_attributes.to_le_bytes());
    b.extend(0x0006_02e7u64.to_le_bytes()); // XFAM
    b.extend(TDX_MRTD);
    b.extend([0x00; 48 * 3]); // MRCONFIGID, MROWNER, MROWNERCONFIG
    for i in 0..4u8 {
        b.extend([0xA0 | i; 48]); // RTMR0..3
    }
    b.extend(spec.report_data);
    if td15 {
        b.extend([0x04; 16]); // TEE_TCB_SVN2
        b.extend([0x00; 48]); // MRSERVICETD
    }
    b
}

fn qe_report(spec: &QuoteSpec, report_data: &[u8; 64]) -> Vec<u8> {
    let mut r = vec![0u8; crate::tdx::QE_REPORT_LEN];
    r[0..16].copy_from_slice(&[0x0F; 16]); // CPUSVN
    r[48..64].copy_from_slice(&spec.qe_attributes);
    r[64..96].copy_from_slice(&[0xE1; 32]); // MRENCLAVE
    r[128..160].copy_from_slice(&spec.qe_mrsigner);
    r[256..258].copy_from_slice(&spec.qe_isv_prod_id.to_le_bytes());
    r[258..260].copy_from_slice(&spec.qe_isv_svn.to_le_bytes()); // ISVSVN
    r[320..384].copy_from_slice(report_data);
    r
}

/// A signed TDX quote: header + body signed by a fresh attestation key, whose
/// QE report is signed by the PCK.
pub fn tdx_quote(pki: &IntelPki, spec: &QuoteSpec) -> Vec<u8> {
    let ak = p256::ecdsa::SigningKey::random(&mut OsRng);
    let ak_xy = ak.verifying_key().to_encoded_point(false).as_bytes()[1..].to_vec();

    let mut q = Vec::new();
    q.extend(spec.version.to_le_bytes());
    q.extend(crate::tdx::ATT_KEY_TYPE_ECDSA_P256.to_le_bytes());
    q.extend(crate::tdx::TEE_TYPE_TDX.to_le_bytes());
    q.extend([0u8; 4]);
    q.extend(crate::tdx::INTEL_QE_VENDOR_ID);
    q.extend([0u8; 20]);
    if spec.version == 4 {
        q.extend(td_body(spec, false));
    } else {
        let body = td_body(spec, spec.body_type == 3);
        q.extend(spec.body_type.to_le_bytes());
        q.extend((body.len() as u32).to_le_bytes());
        q.extend(body);
    }
    let sig: p256::ecdsa::Signature = ak.sign(&q);

    let mut bound = ak_xy.clone();
    bound.extend(&spec.qe_auth_data);
    let qe_rd = spec
        .qe_report_data
        .unwrap_or_else(|| padded(&sha256(&bound)));
    let qe = qe_report(spec, &qe_rd);
    let qe_sig: p256::ecdsa::Signature = pki.pck_key.p256_key().sign(&qe);
    let chain = spec
        .chain_pem
        .clone()
        .unwrap_or_else(|| pck_chain_pem(&[&pki.pck, &pki.inter, &pki.root]));

    let mut cert = qe;
    cert.extend(qe_sig.to_bytes());
    cert.extend((spec.qe_auth_data.len() as u16).to_le_bytes());
    cert.extend(&spec.qe_auth_data);
    cert.extend(spec.cert_data_type.to_le_bytes());
    cert.extend((chain.len() as u32).to_le_bytes());
    cert.extend(chain);

    let mut sd = sig.to_bytes().to_vec();
    sd.extend(&ak_xy);
    sd.extend(crate::tdx::CERT_DATA_QE_REPORT.to_le_bytes());
    sd.extend((cert.len() as u32).to_le_bytes());
    sd.extend(cert);

    q.extend((sd.len() as u32).to_le_bytes());
    q.extend(sd);
    q
}

/// Byte offset of the TD report body in a v4 quote.
pub const V4_BODY_OFFSET: usize = 48;
/// Byte offset of the QE report in a v4 quote built by [`tdx_quote`].
pub const V4_QE_REPORT_OFFSET: usize = 48 + 584 + 4 + 64 + 64 + 2 + 4;
