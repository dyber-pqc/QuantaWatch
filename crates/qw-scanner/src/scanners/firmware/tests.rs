//! End-to-end tests over synthetic firmware images assembled from the real
//! on-disk structures (signature lists, variable headers, LZMA sections, PE
//! certificate tables, PKCS#7, FIT, cpio).

use super::efi::{self, Guid};
use super::*;
use crate::scanners::keystore::der::{
    der_wrap, oid_from_dotted, TAG_INTEGER, TAG_OID, TAG_SEQUENCE,
};

const LIMITS: Limits = Limits {
    max_unpacked_bytes: 64 << 20,
    max_depth: 8,
};

struct TestCert {
    der: Vec<u8>,
    key_pem: String,
}

fn cert(cn: &str) -> TestCert {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(rcgen::DnType::CommonName, cn);
    p.distinguished_name
        .push(rcgen::DnType::OrganizationName, "Example Platforms");
    let c = p.self_signed(&key).unwrap();
    TestCert {
        der: c.der().to_vec(),
        key_pem: key.serialize_pem(),
    }
}

/// One EFI_SIGNATURE_LIST of X.509 entries (one cert per list, as tools write them).
fn esl_x509(der: &[u8]) -> Vec<u8> {
    let mut l = efi::CERT_X509.to_vec();
    l.extend(((28 + 16 + der.len()) as u32).to_le_bytes());
    l.extend(0u32.to_le_bytes());
    l.extend(((16 + der.len()) as u32).to_le_bytes());
    l.extend([0x77u8; 16]);
    l.extend(der);
    l
}

fn esl_sha256(n: usize) -> Vec<u8> {
    let mut l = efi::CERT_SHA256.to_vec();
    l.extend(((28 + n * 48) as u32).to_le_bytes());
    l.extend(0u32.to_le_bytes());
    l.extend(48u32.to_le_bytes());
    for i in 0..n {
        l.extend([0x55u8; 16]);
        l.extend([i as u8; 32]);
    }
    l
}

/// An authenticated NV variable: 60-byte header, UTF-16 name, data.
fn auth_var(name: &str, guid: &Guid, data: &[u8], state: u8) -> Vec<u8> {
    let n: Vec<u8> = name
        .encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect();
    let mut v = vec![0u8; 60];
    v[0..2].copy_from_slice(&0x55aau16.to_le_bytes());
    v[2] = state;
    v[4..8].copy_from_slice(&0x27u32.to_le_bytes());
    v[36..40].copy_from_slice(&(n.len() as u32).to_le_bytes());
    v[40..44].copy_from_slice(&(data.len() as u32).to_le_bytes());
    v[44..60].copy_from_slice(guid);
    v.extend(n);
    v.extend(data);
    while !v.len().is_multiple_of(4) {
        v.push(0xff);
    }
    v
}

fn lzma_section(payload: &[u8]) -> Vec<u8> {
    let packed = lzma::compress_alone(payload);
    let data_off = 4 + 16 + 4;
    let size = data_off + packed.len();
    let mut s = (size as u32).to_le_bytes()[..3].to_vec();
    s.push(0x02);
    s.extend(efi::SECTION_LZMA);
    s.extend((data_off as u16).to_le_bytes());
    s.extend(1u16.to_le_bytes());
    s.extend(packed);
    s
}

/// An EFI section of `ty` around `body`, padded to 4 bytes.
fn section(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut s = ((4 + body.len()) as u32).to_le_bytes()[..3].to_vec();
    s.push(ty);
    s.extend(body);
    while !s.len().is_multiple_of(4) {
        s.push(0);
    }
    s
}

/// EFI_SECTION_COMPRESSION (standard) holding `payload` as an EFI 1.1 or
/// Tiano stream.
fn compression_section(payload: &[u8], v: tiano::Variant) -> Vec<u8> {
    let mut body = (payload.len() as u32).to_le_bytes().to_vec();
    body.push(1);
    body.extend(tiano::literal_stream(payload, v));
    let mut s = ((4 + body.len()) as u32).to_le_bytes()[..3].to_vec();
    s.push(0x01);
    s.extend(body);
    s
}

/// A GUID-defined section with an EDK II encoding GUID around `packed`.
fn guided_section(guid: &Guid, packed: &[u8]) -> Vec<u8> {
    let data_off = 4 + 16 + 4;
    let mut s = ((data_off + packed.len()) as u32).to_le_bytes()[..3].to_vec();
    s.push(0x02);
    s.extend(guid);
    s.extend((data_off as u16).to_le_bytes());
    s.extend(1u16.to_le_bytes());
    s.extend(packed);
    s
}

/// An EDK II Brotli section payload: sizes header, then the stream.
fn brotli_payload(data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut out = (data.len() as u64).to_le_bytes().to_vec();
    out.extend(0x1000u64.to_le_bytes());
    let mut w = brotli::CompressorWriter::new(Vec::new(), 4096, 9, 22);
    w.write_all(data).unwrap();
    out.extend(w.into_inner());
    out
}

/// A certs-plus-signer SignedData ContentInfo (Authenticode-shaped).
fn signed_data(c: &[u8]) -> Vec<u8> {
    let oid = |s: &str| der_wrap(TAG_OID, &oid_from_dotted(s).unwrap());
    let alg = |s: &str| der_wrap(TAG_SEQUENCE, &[oid(s), vec![0x05, 0x00]].concat());
    let (_, x) = x509_parser::parse_x509_certificate(c).unwrap();
    let ias = der_wrap(
        TAG_SEQUENCE,
        &[
            x.tbs_certificate.issuer.as_raw().to_vec(),
            der_wrap(TAG_INTEGER, x.tbs_certificate.raw_serial()),
        ]
        .concat(),
    );
    let signer = der_wrap(
        TAG_SEQUENCE,
        &[
            der_wrap(TAG_INTEGER, &[1]),
            ias,
            alg("2.16.840.1.101.3.4.2.1"),
            der_wrap(TAG_SEQUENCE, &oid("1.2.840.10045.4.3.2")),
            der_wrap(0x04, &[0xaa; 70]),
        ]
        .concat(),
    );
    let sd = der_wrap(
        TAG_SEQUENCE,
        &[
            der_wrap(TAG_INTEGER, &[1]),
            der_wrap(0x31, &alg("2.16.840.1.101.3.4.2.1")),
            der_wrap(TAG_SEQUENCE, &oid("1.3.6.1.4.1.311.2.1.4")),
            der_wrap(0xa0, c),
            der_wrap(0x31, &signer),
        ]
        .concat(),
    );
    der_wrap(
        TAG_SEQUENCE,
        &[oid("1.2.840.113549.1.7.2"), der_wrap(0xa0, &sd)].concat(),
    )
}

fn by_title<'a>(f: &'a [Finding], needle: &str) -> Vec<&'a Finding> {
    f.iter().filter(|x| x.title.contains(needle)).collect()
}

#[test]
fn pkfail_platform_key_db_anchor_and_dbx_in_a_variable_store() {
    let pk = cert("DO NOT TRUST - AMI Test PK");
    let db = cert("Example Platforms Secure Boot CA 2024");
    let revoked = cert("Old Bootloader Signer");
    let mut store = vec![0xffu8; 64];
    store.extend(efi::AUTH_VARIABLE_STORE);
    store.extend([0u8; 12]);
    store.extend(auth_var(
        "PK",
        &efi::GLOBAL_VARIABLE,
        &esl_x509(&pk.der),
        0x3f,
    ));
    store.extend(auth_var(
        "db",
        &efi::IMAGE_SECURITY_DATABASE,
        &esl_x509(&db.der),
        0x3f,
    ));
    let mut dbx = esl_x509(&revoked.der);
    dbx.extend(esl_sha256(3));
    store.extend(auth_var("dbx", &efi::IMAGE_SECURITY_DATABASE, &dbx, 0x3f));
    // A deleted older copy of db is not a trust anchor.
    let stale = cert("Superseded db cert");
    store.extend(auth_var(
        "db",
        &efi::IMAGE_SECURITY_DATABASE,
        &esl_x509(&stale.der),
        0x3c,
    ));
    store.extend(vec![0xffu8; 32]);

    let r = analyze("bios.bin", &store, LIMITS);
    assert!(r.formats.contains("uefi-variable-store"));
    assert!(r.formats.contains("uefi-secure-boot-keys"));
    assert_eq!(r.hash_entries.get("dbx sha256"), Some(&3));
    let f = findings(&r);

    let pkfail = by_title(&f, "PKfail");
    assert_eq!(
        pkfail.len(),
        1,
        "{:#?}",
        f.iter().map(|x| &x.title).collect::<Vec<_>>()
    );
    assert_eq!(pkfail[0].severity, FindingSeverity::Critical);
    assert_eq!(pkfail[0].metadata["firmware_roles"], "secure-boot:PK");
    assert_eq!(pkfail[0].asset.location.source_type, "firmware");

    let anchor = by_title(&f, "Classical firmware trust anchor");
    assert_eq!(anchor.len(), 1);
    assert!(anchor[0].title.contains("Secure Boot CA 2024"));
    assert_eq!(anchor[0].metadata["firmware_roles"], "secure-boot:db");
    assert_eq!(anchor[0].asset.algorithm.as_deref(), Some("ECDSA-P256"));
    assert_eq!(anchor[0].severity, FindingSeverity::High);

    assert_eq!(by_title(&f, "revoked in dbx").len(), 1);
    // The deleted copy carries no Secure Boot role: it is only "embedded".
    let st = by_title(&f, "Superseded db cert");
    assert_eq!(st.len(), 1);
    assert_eq!(st[0].metadata["firmware_roles"], "embedded");
}

#[test]
fn lzma_section_with_a_signed_efi_driver_and_nested_signature_list() {
    let signer = cert("Example Platforms UEFI Driver Signing");
    let anchor = cert("Example Platforms KEK 2025");
    let pe_img = pe::build(11, Some(&signed_data(&signer.der)));
    let mut inner = vec![0u8; 100];
    inner.extend(&pe_img);
    inner.extend([0u8; 32]);
    inner.extend(esl_x509(&anchor.der));
    inner.extend([0u8; 64]);
    let mut image = vec![0xffu8; 4096];
    image.extend(lzma_section(&inner));
    image.extend(vec![0xffu8; 4096]);

    let r = analyze("capsule.cap", &image, LIMITS);
    assert_eq!(r.unpacked_regions, 1);
    assert_eq!(r.efi_images, 1);
    assert_eq!(r.signed_images, 1);
    let f = findings(&r);
    let sig = by_title(&f, "Authenticode");
    assert_eq!(
        sig.len(),
        1,
        "{:#?}",
        f.iter().map(|x| &x.title).collect::<Vec<_>>()
    );
    assert_eq!(sig[0].metadata["digest_algorithm"], "SHA-256");
    assert!(sig[0].metadata["signer"].contains("UEFI Driver Signing"));
    assert_eq!(sig[0].asset.algorithm.as_deref(), Some("ECDSA-P256"));
    assert!(sig[0].asset.location.path.contains("lzma-section"));
    // The signer certificate is inventoried with its role.
    let c = by_title(&f, "UEFI Driver Signing");
    assert!(c.iter().any(|x| x
        .metadata
        .get("firmware_roles")
        .is_some_and(|r| r.contains("authenticode-signer"))));
    // A signature list outside any named variable is inventoried, but not
    // called a trust anchor: it may as well be a dbx revocation.
    let a = by_title(&f, "KEK 2025");
    assert_eq!(a.len(), 1);
    assert!(a[0]
        .title
        .starts_with("Classical certificate in a Secure Boot signature list"));
    assert_eq!(a[0].severity, FindingSeverity::Medium);
    assert_eq!(
        a[0].metadata["firmware_roles"],
        "secure-boot:signature-list"
    );
}

#[test]
fn brotli_section_holding_a_tiano_compression_section_with_a_signed_driver() {
    let signer = cert("Example Platforms Tiano Driver Signing");
    let anchor = cert("Example Platforms db CA 2026");
    let pe_img = pe::build(11, Some(&signed_data(&signer.der)));
    // What a driver file's compression section holds: PE32 and RAW sections.
    let mut chain = section(0x10, &pe_img);
    chain.extend(section(0x19, &esl_x509(&anchor.der)));
    let inner = compression_section(&chain, tiano::Variant::Tiano);
    let mut image = vec![0xffu8; 1024];
    image.extend(guided_section(
        &efi::SECTION_BROTLI,
        &brotli_payload(&inner),
    ));
    image.extend(vec![0xffu8; 1024]);

    let r = analyze("aptio.rom", &image, LIMITS);
    assert_eq!(r.unpacked_regions, 2, "{:?}", r.opaque);
    assert!(r.opaque.is_empty(), "{:?}", r.opaque);
    assert_eq!(r.signed_images, 1);
    let f = findings(&r);
    let sig = by_title(&f, "Authenticode");
    assert_eq!(sig.len(), 1);
    let path = &sig[0].asset.location.path;
    assert!(
        path.contains("brotli-section") && path.contains("compression-section"),
        "{path}"
    );
    assert_eq!(by_title(&f, "db CA 2026").len(), 1);
}

#[test]
fn efi_compression_and_tiano_guided_sections_are_unpacked() {
    let c = cert("Example Platforms Option ROM Signing");
    let pe_img = pe::build(11, Some(&signed_data(&c.der)));
    let chain = section(0x10, &pe_img);
    let mut image = vec![0u8; 64];
    image.extend(compression_section(&chain, tiano::Variant::Efi));
    image.extend(guided_section(
        &efi::SECTION_TIANO,
        &tiano::literal_stream(&section(0x19, &esl_sha256(3)), tiano::Variant::Tiano),
    ));
    let r = analyze("option.rom", &image, LIMITS);
    assert_eq!(r.unpacked_regions, 2, "{:?}", r.opaque);
    assert_eq!(r.signed_images, 1);
    assert_eq!(r.hash_entries.values().sum::<usize>(), 3);

    // Damaged code tables: counted as not unpacked, not mis-read. (Section
    // header 4 + 5 bytes, stream header 8, block size 2 bytes.)
    let mut bad = compression_section(&chain, tiano::Variant::Tiano);
    bad[19..24].fill(0xff);
    let r = analyze("bad.rom", &bad, LIMITS);
    assert_eq!(r.signed_images, 0);
    assert_eq!(r.opaque.get("compression-section"), Some(&1));
}

#[test]
fn fit_signatures_keys_and_weak_hashes() {
    use super::fdt::build::{dtb, Node};
    let fit = Node::new("")
        .child(
            Node::new("images").child(
                Node::new("kernel-1")
                    .child(Node::new("hash-1").s("algo", "sha1"))
                    .child(
                        Node::new("signature-1")
                            .s("algo", "sha256,rsa2048")
                            .s("key-name-hint", "prod"),
                    ),
            ),
        )
        .child(
            Node::new("signature").child(
                Node::new("key-prod")
                    .s("algo", "sha256,rsa2048")
                    .u("rsa,num-bits", 2048)
                    .s("required", "image")
                    .s("key-name-hint", "prod"),
            ),
        );
    let mut image = vec![0u8; 512];
    image.extend(dtb(&fit));
    let r = analyze("router.itb", &image, LIMITS);
    assert!(r.formats.contains("u-boot-fit"));
    let f = findings(&r);
    let sig = by_title(&f, "U-Boot FIT signature");
    assert_eq!(sig.len(), 1);
    assert_eq!(sig[0].asset.algorithm.as_deref(), Some("RSA-2048"));
    assert_eq!(sig[0].asset.key_length, Some(2048));
    let key = by_title(&f, "Classical firmware verification key");
    assert_eq!(key.len(), 1);
    assert_eq!(
        key[0].metadata["firmware_roles"],
        "u-boot-verified-boot-key"
    );
    let h = by_title(&f, "FIT image hash uses SHA-1");
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].pqc_status, PqcStatus::ClassicalWeak);
}

#[test]
fn squashfs_rootfs_files_are_analyzed_with_their_paths() {
    let c = cert("router.example.com");
    let mut lib = b"\x7fELF\x02\x01\x01\0".to_vec();
    lib.extend([0u8; 56]);
    lib.extend(b"\0\0OpenSSL 1.1.1k  25 Mar 2021\0");
    let fs = squashfs::build_test_image(&[
        (
            "etc/ssl/private/uhttpd.key",
            Some(c.key_pem.as_bytes()),
            None,
        ),
        ("etc/ssl/certs/uhttpd.der", Some(&c.der), None),
        ("usr/lib/libcrypto.so.1.1", Some(&lib), None),
        ("usr/lib/libcrypto.so", None, Some("libcrypto.so.1.1")),
    ]);
    // A router image: a kernel blob, then the root file system.
    let mut image = vec![0x5au8; 8192];
    image.extend(&fs);
    let r = analyze("router.bin", &image, LIMITS);
    assert!(r.formats.contains("squashfs"));
    assert!(r.opaque.is_empty(), "{:?}", r.opaque);
    let f = findings(&r);
    let pk = by_title(&f, "Private key embedded in firmware");
    assert_eq!(
        pk.len(),
        1,
        "{:#?}",
        f.iter().map(|x| &x.title).collect::<Vec<_>>()
    );
    assert!(
        pk[0]
            .asset
            .location
            .path
            .contains("squashfs/etc/ssl/private/uhttpd.key"),
        "{}",
        pk[0].asset.location.path
    );
    assert_eq!(by_title(&f, "router.example.com").len(), 1);
    assert!(f.iter().any(|x| x.title.contains("OpenSSL")
        && x.asset.location.path.contains("usr/lib/libcrypto.so.1.1")));
}

#[test]
fn private_key_in_gzip_cpio_rootfs_is_reported_without_material() {
    let c = cert("device.example.com");
    let mut cpio = Vec::new();
    let mut add = |name: &str, data: &[u8]| {
        let namesize = name.len() + 1;
        let hdr =
            format!(
            "070701{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
            1, 0o100644, 0, 0, 1, 0, data.len(), 0, 0, 0, 0, namesize, 0
        );
        cpio.extend(hdr.as_bytes());
        cpio.extend(name.as_bytes());
        cpio.push(0);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
        cpio.extend(data);
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
    };
    add("etc/ssl/private/device.key", c.key_pem.as_bytes());
    let mut lib = b"\x7fELF\x02\x01\x01\0".to_vec();
    lib.extend([0u8; 56]);
    lib.extend(b"\0\0OpenSSL 1.1.1k  25 Mar 2021\0");
    add("usr/lib/libcrypto.so.1.1", &lib);
    add("TRAILER!!!", b"");
    use std::io::Write;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&cpio).unwrap();
    let mut image = vec![0u8; 256];
    image.extend(gz.finish().unwrap());

    let r = analyze("bmc.img", &image, LIMITS);
    assert!(r.formats.contains("gzip"));
    assert!(r.formats.contains("cpio"));
    let f = findings(&r);
    let pk = by_title(&f, "Private key embedded in firmware");
    assert_eq!(
        pk.len(),
        1,
        "{:#?}",
        f.iter().map(|x| &x.title).collect::<Vec<_>>()
    );
    assert_eq!(pk[0].severity, FindingSeverity::Critical);
    // No line of the key's base64 body appears anywhere in the findings.
    let json = serde_json::to_string(&f).unwrap();
    for line in c.key_pem.lines().filter(|l| !l.starts_with("-----")) {
        assert!(!json.contains(line), "key material leaked");
    }
    let lib = f
        .iter()
        .find(|x| matches!(x.asset.asset_type, CryptoAssetType::CryptoLibrary))
        .expect("OpenSSL found in the rootfs");
    assert!(lib.title.contains("1.1.1k"), "{}", lib.title);
    assert!(lib.asset.location.path.contains("usr/lib/libcrypto.so.1.1"));
}

#[test]
fn edk2_openssl_markers_infer_the_release_line() {
    let mut image = vec![0u8; 64];
    image.extend(b"OpenSSL PKCS#1 RSA\0OpenSSL SIPHASH method\0OpenSSL X448 algorithm\0");
    let r = analyze("fv.bin", &image, LIMITS);
    let f = findings(&r);
    let lib = by_title(&f, "OpenSSL 1.1.1 line");
    assert_eq!(lib.len(), 1);
    assert_eq!(lib[0].category, FindingCategory::VulnerableLibrary);

    let mut v3 = vec![0u8; 64];
    v3.extend(b"OpenSSL PKCS#1 RSA\0OpenSSL Default Provider\0");
    let f = findings(&analyze("fv3.bin", &v3, LIMITS));
    assert_eq!(by_title(&f, "OpenSSL 3.x in firmware").len(), 1);
}

#[test]
fn capsule_rsa2048_sha256_signature_block() {
    let mut w = Vec::new();
    let len = 8 + 16 + 16 + 256 + 256;
    w.extend((len as u32).to_le_bytes());
    w.extend(0x0200u16.to_le_bytes());
    w.extend(0x0ef1u16.to_le_bytes());
    w.extend(efi::CERT_TYPE_RSA2048_SHA256);
    w.extend([0x11u8; 16]); // HashType
    w.extend([0xc3u8; 256]); // public key
    w.extend([0x5au8; 256]); // signature
    let mut image = vec![0u8; 40];
    image.extend(w);
    let f = findings(&analyze("update.cap", &image, LIMITS));
    assert_eq!(
        by_title(&f, "UEFI capsule RSA2048/SHA-256 signature").len(),
        1
    );
    let k = by_title(&f, "Classical firmware verification key");
    assert_eq!(k.len(), 1);
    assert_eq!(k[0].asset.key_length, Some(2048));
}

#[test]
fn unpacking_budget_is_enforced_and_reported() {
    let payload = vec![0x41u8; 200_000];
    let mut image = lzma_section(&payload);
    image.extend(lzma_section(&[0x42u8; 300_000]));
    let r = analyze(
        "big.bin",
        &image,
        Limits {
            max_unpacked_bytes: 250_000,
            max_depth: 4,
        },
    );
    assert_eq!(r.unpacked_regions, 1);
    assert!(r.unpacked_bytes <= 250_000);
    // The second section exceeds the remaining budget: LZMA refuses it.
    assert_eq!(r.opaque.get("lzma-section"), Some(&1));
}

#[test]
fn secure_boot_inventory_from_agent_variables() {
    let pk = cert("DO NOT TRUST - AMI Test PK");
    let db = cert("Example Platforms Secure Boot CA 2024");
    // Linux efivarfs data carries a 4-byte attribute prefix.
    let mut pk_var = 0x27u32.to_le_bytes().to_vec();
    pk_var.extend(esl_x509(&pk.der));
    let mut db_var = esl_x509(&db.der);
    db_var.extend(esl_sha256(2));
    let inv = secure_boot::inventory(&[
        ("PK", &pk_var),
        ("db", &db_var),
        ("dbx", &esl_sha256(5)),
        ("KEK", b"\x01\x02"),
    ]);
    assert!(inv.test_platform_key);
    assert!(inv.classical_anchor);
    assert!(!inv.pqc_anchor);
    assert_eq!(inv.anchor_algorithms, vec!["ECDSA-P256".to_string()]);
    let pkv = &inv.variables[0];
    assert!(pkv.parsed);
    assert_eq!(pkv.certificates.len(), 1);
    assert!(pkv.certificates[0].test_key);
    assert_eq!(inv.variables[1].hashes, 2);
    assert_eq!(inv.variables[2].hashes, 5);
    assert!(!inv.variables[3].parsed);
}

#[test]
fn garbage_does_not_panic() {
    let mut x: u64 = 0x9e3779b97f4a7c15;
    let mut buf = Vec::with_capacity(1 << 20);
    for _ in 0..(1 << 20) {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        buf.push((x >> 24) as u8);
    }
    // Sprinkle magics so every parser gets exercised on junk.
    for (i, m) in [
        &b"_FVH"[..],
        &efi::CERT_X509,
        &efi::SECTION_LZMA,
        &[0x1f, 0x8b, 0x08, 0],
        b"MZ",
        &[0xd0, 0x0d, 0xfe, 0xed],
        b"070701",
        b"-----BEGIN CERTIFICATE-----",
        super::pkcs7::SIGNED_DATA_OID_DER,
    ]
    .iter()
    .enumerate()
    {
        let o = 1000 + i * 70_000;
        buf[o..o + m.len()].copy_from_slice(m);
    }
    let r = analyze("junk.bin", &buf, LIMITS);
    let _ = findings(&r);
}
