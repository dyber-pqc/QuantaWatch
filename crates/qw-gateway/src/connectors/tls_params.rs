//! TLS parameter normalisation + PQC classification for passively observed
//! sessions: protocol versions, cipher suites and key-exchange groups.
//!
//! Key-exchange groups are where post-quantum shows up on the wire. The hybrid
//! groups are registered in the IANA "TLS Supported Groups" registry
//! (draft-ietf-tls-ecdhe-mlkem / draft-ietf-tls-mlkem):
//!
//! | codepoint | name                    | kind                       |
//! |-----------|-------------------------|----------------------------|
//! | 0x11EB    | SecP256r1MLKEM768       | hybrid                     |
//! | 0x11EC    | X25519MLKEM768          | hybrid (Chrome/Firefox/CF) |
//! | 0x11ED    | SecP384r1MLKEM1024      | hybrid                     |
//! | 0x0200-2  | MLKEM512/768/1024       | pure ML-KEM                |
//! | 0x6399    | X25519Kyber768Draft00   | hybrid, obsolete pre-FIPS  |
//! | 0x639A    | SecP256r1Kyber768Draft00| hybrid, obsolete pre-FIPS  |
//!
//! How the sensors log them:
//!
//! * **Zeek** writes the server-selected group to `ssl.log`'s `curve` column —
//!   from the TLS 1.3 ServerHello `key_share` (`ssl_extension_key_share`, only
//!   when the server sent exactly one share) or the TLS 1.2
//!   ServerKeyExchange (`ssl_ecdh_server_params`) — as a name looked up in
//!   `SSL::ec_curves` (scripts/base/protocols/ssl/consts.zeek). Current Zeek
//!   names the hybrids exactly as IANA does (`[4588] = "X25519MLKEM768"`,
//!   `[4587] = "SecP256r1MLKEM768"`, `[4589] = "SecP384r1MLKEM1024"`,
//!   `[512..514] = "MLKEM512/768/1024"`, `[25497] = "X25519Kyber768Draft00"`);
//!   codepoints a given Zeek build doesn't know are logged through the table's
//!   `&default` as `unknown-<decimal>` (so an older sensor writes
//!   `unknown-4588`). Both forms are recognised here. A group from this
//!   column is recorded as *measured*; the labels below are *inferred*.
//! * **Suricata** (8.0, `output-json-tls.c` + `rust/src/handshake.rs`) does
//!   *not* log the negotiated group: `tls.server_handshake` carries only
//!   `version`, the chosen `cipher` (numeric IANA id) and `exts`, and the
//!   client's offered groups appear only in the JA3 string's fourth field
//!   (`tls.ja3.string`, decimal codepoints). We therefore record whether the
//!   client *offered* a PQ group; when it offered none, the session can only
//!   have been classical, which we infer explicitly.

use qw_scanner::PqcStatus;

/// (codepoint, IANA name, status).
const GROUPS: &[(u16, &str, PqcStatus)] = &[
    (1, "sect163k1", PqcStatus::ClassicalWeak),
    (2, "sect163r1", PqcStatus::ClassicalWeak),
    (3, "sect163r2", PqcStatus::ClassicalWeak),
    (4, "sect193r1", PqcStatus::ClassicalWeak),
    (5, "sect193r2", PqcStatus::ClassicalWeak),
    (6, "sect233k1", PqcStatus::ClassicalWeak),
    (7, "sect233r1", PqcStatus::ClassicalWeak),
    (8, "sect239k1", PqcStatus::ClassicalWeak),
    (9, "sect283k1", PqcStatus::ClassicalSecure),
    (10, "sect283r1", PqcStatus::ClassicalSecure),
    (11, "sect409k1", PqcStatus::ClassicalSecure),
    (12, "sect409r1", PqcStatus::ClassicalSecure),
    (13, "sect571k1", PqcStatus::ClassicalSecure),
    (14, "sect571r1", PqcStatus::ClassicalSecure),
    (15, "secp160k1", PqcStatus::ClassicalWeak),
    (16, "secp160r1", PqcStatus::ClassicalWeak),
    (17, "secp160r2", PqcStatus::ClassicalWeak),
    (18, "secp192k1", PqcStatus::ClassicalWeak),
    (19, "secp192r1", PqcStatus::ClassicalWeak),
    (20, "secp224k1", PqcStatus::ClassicalWeak),
    (21, "secp224r1", PqcStatus::ClassicalWeak),
    (22, "secp256k1", PqcStatus::ClassicalSecure),
    (23, "secp256r1", PqcStatus::ClassicalSecure),
    (24, "secp384r1", PqcStatus::ClassicalSecure),
    (25, "secp521r1", PqcStatus::ClassicalSecure),
    (26, "brainpoolP256r1", PqcStatus::ClassicalSecure),
    (27, "brainpoolP384r1", PqcStatus::ClassicalSecure),
    (28, "brainpoolP512r1", PqcStatus::ClassicalSecure),
    (29, "x25519", PqcStatus::ClassicalSecure),
    (30, "x448", PqcStatus::ClassicalSecure),
    (31, "brainpoolP256r1tls13", PqcStatus::ClassicalSecure),
    (32, "brainpoolP384r1tls13", PqcStatus::ClassicalSecure),
    (33, "brainpoolP512r1tls13", PqcStatus::ClassicalSecure),
    (34, "GC256A", PqcStatus::ClassicalSecure),
    (35, "GC256B", PqcStatus::ClassicalSecure),
    (36, "GC256C", PqcStatus::ClassicalSecure),
    (37, "GC256D", PqcStatus::ClassicalSecure),
    (38, "GC512A", PqcStatus::ClassicalSecure),
    (39, "GC512B", PqcStatus::ClassicalSecure),
    (40, "GC512C", PqcStatus::ClassicalSecure),
    (41, "curveSM2", PqcStatus::ClassicalSecure),
    (256, "ffdhe2048", PqcStatus::ClassicalSecure),
    (257, "ffdhe3072", PqcStatus::ClassicalSecure),
    (258, "ffdhe4096", PqcStatus::ClassicalSecure),
    (259, "ffdhe6144", PqcStatus::ClassicalSecure),
    (260, "ffdhe8192", PqcStatus::ClassicalSecure),
    (512, "MLKEM512", PqcStatus::PqcReady),
    (513, "MLKEM768", PqcStatus::PqcReady),
    (514, "MLKEM1024", PqcStatus::PqcReady),
    (4587, "SecP256r1MLKEM768", PqcStatus::Hybrid),
    (4588, "X25519MLKEM768", PqcStatus::Hybrid),
    (4589, "SecP384r1MLKEM1024", PqcStatus::Hybrid),
    (25497, "X25519Kyber768Draft00", PqcStatus::Hybrid),
    (25498, "SecP256r1Kyber768Draft00", PqcStatus::Hybrid),
];

/// Synthetic "group" labels for sessions whose key exchange we can still pin
/// down without a logged group.
pub const KX_RSA: &str = "RSA-key-transport";
pub const KX_DHE: &str = "DHE";
pub const KX_CLASSICAL_INFERRED: &str = "classical (client offered no PQ group)";
/// TLS <= 1.2 session with no logged curve: the hybrid ML-KEM groups are
/// TLS 1.3-only, so the key exchange was classical.
pub const KX_PRE13: &str = "classical (TLS 1.2 or earlier)";

/// Is this one of the synthetic labels above, i.e. a key exchange that was
/// inferred rather than logged by the sensor?
pub fn is_inferred_label(name: &str) -> bool {
    matches!(name, KX_RSA | KX_DHE | KX_CLASSICAL_INFERRED | KX_PRE13)
}

/// Name for a group codepoint, if known.
pub fn group_name(cp: u16) -> Option<&'static str> {
    GROUPS.iter().find(|g| g.0 == cp).map(|g| g.1)
}

/// Is this codepoint a post-quantum (pure or hybrid) group?
pub fn is_pq_codepoint(cp: u16) -> bool {
    GROUPS
        .iter()
        .find(|g| g.0 == cp)
        .map(|g| matches!(g.2, PqcStatus::Hybrid | PqcStatus::PqcReady))
        // Unassigned codepoints in the ML-KEM/hybrid blocks we know about.
        .unwrap_or((0x0200..=0x02FF).contains(&cp) || (0x11E0..=0x11FF).contains(&cp))
}

fn parse_codepoint(s: &str) -> Option<u16> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u16::from_str_radix(h, 16).ok();
    }
    s.parse().ok()
}

/// Normalise a group as logged (`X25519MLKEM768`, `x25519mlkem768`,
/// `unknown-4588`, `4588`, `0x11ec`, `secp256r1`, `prime256v1`…) to its IANA
/// name. Unrecognised values pass through trimmed.
pub fn normalize_group(raw: &str) -> String {
    let t = raw.trim();
    if t.is_empty() || t == "-" {
        return String::new();
    }
    let lower = t.to_ascii_lowercase();
    let cp = lower
        .strip_prefix("unknown-")
        .and_then(parse_codepoint)
        .or_else(|| parse_codepoint(&lower));
    if let Some(cp) = cp {
        return group_name(cp)
            .map(str::to_string)
            .unwrap_or_else(|| format!("0x{cp:04x}"));
    }
    let squashed: String = lower
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let alias = match squashed.as_str() {
        "prime256v1" | "p256" => Some("secp256r1"),
        "p384" => Some("secp384r1"),
        "p521" => Some("secp521r1"),
        "curve25519" => Some("x25519"),
        "x25519kyber768" => Some("X25519Kyber768Draft00"),
        _ => None,
    };
    if let Some(a) = alias {
        return a.to_string();
    }
    GROUPS
        .iter()
        .find(|g| {
            g.1.to_ascii_lowercase()
                .chars()
                .filter(|c| c.is_ascii_alphanumeric())
                .collect::<String>()
                == squashed
        })
        .map(|g| g.1.to_string())
        .unwrap_or_else(|| t.to_string())
}

/// PQC status of a (normalised) key-exchange group.
pub fn classify_group(name: &str) -> PqcStatus {
    if let Some(g) = GROUPS.iter().find(|g| g.1 == name) {
        return g.2;
    }
    if name == KX_RSA || name == KX_DHE || name == KX_CLASSICAL_INFERRED || name == KX_PRE13 {
        return PqcStatus::ClassicalSecure;
    }
    if let Some(cp) = name
        .strip_prefix("0x")
        .and_then(|h| u16::from_str_radix(h, 16).ok())
    {
        if is_pq_codepoint(cp) {
            return PqcStatus::Hybrid;
        }
        return PqcStatus::Unknown;
    }
    // Vendor / experimental spellings (e.g. OQS "p256_mlkem768").
    let l = name.to_ascii_lowercase();
    let pq = l.contains("mlkem") || l.contains("ml-kem") || l.contains("kyber");
    let classical = l.contains("x25519")
        || l.contains("x448")
        || l.contains("secp")
        || l.contains("p256")
        || l.contains("p384")
        || l.contains("p521");
    match (pq, classical) {
        (true, true) => PqcStatus::Hybrid,
        (true, false) => PqcStatus::PqcReady,
        (false, true) => PqcStatus::ClassicalSecure,
        _ => PqcStatus::Unknown,
    }
}

/// Normalise a protocol version as Zeek (`TLSv12`, `TLSv13`, `TLSv13-draft23`,
/// `DTLSv12`, `SSLv3`) or Suricata (`TLS 1.2`, `TLS 1.3`, `TLSv1`, `SSLv3`)
/// logs it, to the display form the active TLS scanner uses ("TLS 1.3").
pub fn normalize_version(raw: &str) -> String {
    let t = raw.trim();
    let s: String = t
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    let (proto, rest) = if let Some(r) = s.strip_prefix("dtls") {
        ("DTLS", r)
    } else if let Some(r) = s.strip_prefix("tls") {
        ("TLS", r)
    } else if let Some(r) = s.strip_prefix("ssl") {
        ("SSL", r)
    } else {
        return t.to_string();
    };
    let rest = rest.strip_prefix('v').unwrap_or(rest);
    let v = if proto == "SSL" {
        match rest.chars().next() {
            Some('2') => "2.0",
            Some('3') => "3.0",
            _ => return t.to_string(),
        }
    } else if rest.starts_with("13") {
        "1.3"
    } else if rest.starts_with("12") {
        "1.2"
    } else if rest.starts_with("11") {
        "1.1"
    } else if rest == "1" || rest.starts_with("10") {
        "1.0"
    } else {
        return t.to_string();
    };
    format!("{proto} {v}")
}

/// PQC status of a protocol version alone.
pub fn classify_version(v: &str) -> PqcStatus {
    match v {
        "TLS 1.3" | "TLS 1.2" | "DTLS 1.2" | "DTLS 1.3" => PqcStatus::ClassicalSecure,
        "TLS 1.1" | "TLS 1.0" | "DTLS 1.0" | "SSL 3.0" | "SSL 2.0" => PqcStatus::ClassicalWeak,
        _ => PqcStatus::Unknown,
    }
}

/// Can this protocol version carry a (hybrid) ML-KEM key exchange at all? The
/// hybrid groups are defined for TLS 1.3 only.
pub fn version_can_be_pq(v: &str) -> bool {
    matches!(v, "TLS 1.3" | "DTLS 1.3")
}

/// IANA cipher-suite id -> name, for the suites seen in practice (Suricata
/// logs `server_handshake.cipher` as a number).
const CIPHERS: &[(u16, &str)] = &[
    (0x1301, "TLS_AES_128_GCM_SHA256"),
    (0x1302, "TLS_AES_256_GCM_SHA384"),
    (0x1303, "TLS_CHACHA20_POLY1305_SHA256"),
    (0x1304, "TLS_AES_128_CCM_SHA256"),
    (0x1305, "TLS_AES_128_CCM_8_SHA256"),
    (0xC02B, "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xC02C, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0xC030, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0xCCA8, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCA9, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xCCAA, "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256"),
    (0xC009, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA"),
    (0xC00A, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC014, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA"),
    (0xC023, "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xC024, "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384"),
    (0xC027, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0xC028, "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
    (0xC012, "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0xC011, "TLS_ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x009E, "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009F, "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384"),
    (0x0033, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0039, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0067, "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006B, "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0005, "TLS_RSA_WITH_RC4_128_SHA"),
    (0x0004, "TLS_RSA_WITH_RC4_128_MD5"),
    (0x0009, "TLS_RSA_WITH_DES_CBC_SHA"),
    (0x0003, "TLS_RSA_EXPORT_WITH_RC4_40_MD5"),
    (0x0001, "TLS_RSA_WITH_NULL_MD5"),
    (0x0002, "TLS_RSA_WITH_NULL_SHA"),
];

/// Name for a numeric cipher-suite id (`0x%04x` when not in the table).
pub fn cipher_name(id: u16) -> String {
    CIPHERS
        .iter()
        .find(|c| c.0 == id)
        .map(|c| c.1.to_string())
        .unwrap_or_else(|| format!("0x{id:04x}"))
}

/// PQC status of a cipher suite name (the symmetric + key-transport part).
pub fn classify_cipher(name: &str) -> PqcStatus {
    let u = name.to_ascii_uppercase();
    if u.is_empty() || u.starts_with("0X") {
        return PqcStatus::Unknown;
    }
    if u.contains("RC4")
        || u.contains("3DES")
        || u.contains("_DES_")
        || u.contains("DES40")
        || u.contains("NULL")
        || u.contains("EXPORT")
        || u.contains("_ANON_")
        || u.ends_with("_MD5")
    {
        return PqcStatus::ClassicalWeak;
    }
    if u.contains("AES") || u.contains("CHACHA20") || u.contains("CAMELLIA") || u.contains("ARIA") {
        return PqcStatus::ClassicalSecure;
    }
    PqcStatus::Unknown
}

/// For TLS <= 1.2 sessions without a logged curve, the cipher suite still
/// tells us the key-exchange family.
pub fn kx_from_cipher(cipher: &str) -> Option<&'static str> {
    let u = cipher.to_ascii_uppercase();
    if u.starts_with("TLS_RSA_") || u.starts_with("SSL_RSA_") {
        Some(KX_RSA)
    } else if u.starts_with("TLS_DHE_") || u.starts_with("SSL_DHE_") {
        Some(KX_DHE)
    } else {
        None
    }
}

/// The client's offered groups from a JA3 string
/// (`SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`).
pub fn ja3_groups(ja3: &str) -> Option<Vec<u16>> {
    let field = ja3.split(',').nth(3)?;
    Some(
        field
            .split('-')
            .filter_map(|g| g.trim().parse::<u16>().ok())
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeek_group_spellings_normalise() {
        // Current Zeek consts.zeek names.
        assert_eq!(normalize_group("X25519MLKEM768"), "X25519MLKEM768");
        assert_eq!(normalize_group("SecP256r1MLKEM768"), "SecP256r1MLKEM768");
        assert_eq!(normalize_group("x25519"), "x25519");
        // Older Zeek: the codepoint falls through the &default.
        assert_eq!(normalize_group("unknown-4588"), "X25519MLKEM768");
        assert_eq!(normalize_group("unknown-4589"), "SecP384r1MLKEM1024");
        assert_eq!(normalize_group("unknown-25497"), "X25519Kyber768Draft00");
        // Numeric / hex / alias spellings from other tooling.
        assert_eq!(normalize_group("0x11ec"), "X25519MLKEM768");
        assert_eq!(normalize_group("4587"), "SecP256r1MLKEM768");
        assert_eq!(normalize_group("prime256v1"), "secp256r1");
        assert_eq!(normalize_group("x25519_mlkem768"), "X25519MLKEM768");
        assert_eq!(normalize_group("unknown-65000"), "0xfde8");
        assert_eq!(normalize_group("-"), "");
    }

    #[test]
    fn zeek_curve_names_map_to_group_vocabulary() {
        // Names SSL::ec_curves writes for the groups we classify, plus the
        // `unknown-<decimal>` fallback of a sensor that predates them.
        for (zeek, ours, status) in [
            ("x25519", "x25519", PqcStatus::ClassicalSecure),
            ("x448", "x448", PqcStatus::ClassicalSecure),
            ("secp256r1", "secp256r1", PqcStatus::ClassicalSecure),
            ("secp384r1", "secp384r1", PqcStatus::ClassicalSecure),
            ("secp521r1", "secp521r1", PqcStatus::ClassicalSecure),
            ("ffdhe2048", "ffdhe2048", PqcStatus::ClassicalSecure),
            ("X25519MLKEM768", "X25519MLKEM768", PqcStatus::Hybrid),
            ("SecP256r1MLKEM768", "SecP256r1MLKEM768", PqcStatus::Hybrid),
            (
                "SecP384r1MLKEM1024",
                "SecP384r1MLKEM1024",
                PqcStatus::Hybrid,
            ),
            ("MLKEM512", "MLKEM512", PqcStatus::PqcReady),
            ("MLKEM768", "MLKEM768", PqcStatus::PqcReady),
            ("MLKEM1024", "MLKEM1024", PqcStatus::PqcReady),
            (
                "X25519Kyber768Draft00",
                "X25519Kyber768Draft00",
                PqcStatus::Hybrid,
            ),
            (
                "SecP256r1Kyber768Draft00",
                "SecP256r1Kyber768Draft00",
                PqcStatus::Hybrid,
            ),
            ("unknown-4587", "SecP256r1MLKEM768", PqcStatus::Hybrid),
            ("unknown-4588", "X25519MLKEM768", PqcStatus::Hybrid),
            ("unknown-513", "MLKEM768", PqcStatus::PqcReady),
            ("unknown-29", "x25519", PqcStatus::ClassicalSecure),
        ] {
            let g = normalize_group(zeek);
            assert_eq!(g, ours, "{zeek}");
            assert_eq!(classify_group(&g), status, "{zeek}");
            assert!(!is_inferred_label(&g), "{zeek} is a measured group");
        }
        for l in [KX_RSA, KX_DHE, KX_PRE13, KX_CLASSICAL_INFERRED] {
            assert!(is_inferred_label(l));
        }
    }

    #[test]
    fn groups_classify() {
        assert_eq!(classify_group("X25519MLKEM768"), PqcStatus::Hybrid);
        assert_eq!(classify_group("SecP384r1MLKEM1024"), PqcStatus::Hybrid);
        assert_eq!(classify_group("X25519Kyber768Draft00"), PqcStatus::Hybrid);
        assert_eq!(classify_group("MLKEM1024"), PqcStatus::PqcReady);
        assert_eq!(classify_group("x25519"), PqcStatus::ClassicalSecure);
        assert_eq!(classify_group("secp224r1"), PqcStatus::ClassicalWeak);
        assert_eq!(classify_group(KX_RSA), PqcStatus::ClassicalSecure);
        assert_eq!(classify_group("p256_mlkem768"), PqcStatus::Hybrid);
        assert_eq!(classify_group("0x11ef"), PqcStatus::Hybrid);
        assert_eq!(classify_group("0xfde8"), PqcStatus::Unknown);
    }

    #[test]
    fn versions_normalise() {
        assert_eq!(normalize_version("TLSv13"), "TLS 1.3");
        assert_eq!(normalize_version("TLSv12"), "TLS 1.2");
        assert_eq!(normalize_version("TLSv10"), "TLS 1.0");
        assert_eq!(normalize_version("TLSv13-draft23"), "TLS 1.3");
        assert_eq!(normalize_version("DTLSv12"), "DTLS 1.2");
        assert_eq!(normalize_version("SSLv3"), "SSL 3.0");
        assert_eq!(normalize_version("TLS 1.2"), "TLS 1.2");
        assert_eq!(normalize_version("TLS 1.3"), "TLS 1.3");
        assert_eq!(normalize_version("TLSv1"), "TLS 1.0");
        assert_eq!(normalize_version("UNDETERMINED"), "UNDETERMINED");
        assert_eq!(classify_version("TLS 1.0"), PqcStatus::ClassicalWeak);
        assert_eq!(classify_version("TLS 1.3"), PqcStatus::ClassicalSecure);
    }

    #[test]
    fn ciphers() {
        assert_eq!(cipher_name(0x1302), "TLS_AES_256_GCM_SHA384");
        assert_eq!(cipher_name(0xBEEF), "0xbeef");
        assert_eq!(
            classify_cipher("TLS_AES_128_GCM_SHA256"),
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            classify_cipher("TLS_RSA_WITH_RC4_128_SHA"),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            classify_cipher("TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
            PqcStatus::ClassicalWeak
        );
        assert_eq!(classify_cipher("0xbeef"), PqcStatus::Unknown);
        assert_eq!(
            kx_from_cipher("TLS_RSA_WITH_AES_128_GCM_SHA256"),
            Some(KX_RSA)
        );
        assert_eq!(
            kx_from_cipher("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            None
        );
    }

    #[test]
    fn ja3_offered_groups() {
        let ja3 = "771,4865-4866-4867,0-23-65281-10-11-35-16-5-13-51-45-43,4588-29-23-24,0";
        let g = ja3_groups(ja3).unwrap();
        assert_eq!(g, vec![4588, 29, 23, 24]);
        assert!(g.iter().any(|c| is_pq_codepoint(*c)));
        assert!(!is_pq_codepoint(29));
        assert_eq!(ja3_groups("771,4865,0,,0"), Some(vec![]));
        assert_eq!(ja3_groups("bogus"), None);
    }
}
