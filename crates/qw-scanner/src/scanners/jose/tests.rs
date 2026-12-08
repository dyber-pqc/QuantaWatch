use super::*;

fn b64u(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// A modulus of exactly `bits` bits (top bit set), base64url.
fn modulus(bits: usize) -> String {
    let mut n = vec![0xA5u8; bits / 8];
    n[0] = 0xC3;
    b64u(&n)
}

fn by_alg<'a>(fs: &'a [Finding], alg: &str) -> Vec<&'a Finding> {
    fs.iter()
        .filter(|f| f.metadata.get("jose_alg").map(String::as_str) == Some(alg))
        .collect()
}

#[test]
fn rfc7638_thumbprint_and_key_sizes() {
    // RFC 7638 section 3.1.
    let k = serde_json::json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29"
    });
    let j = describe_jwk(&k).unwrap();
    assert_eq!(
        j.thumbprint.as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
    assert_eq!(j.bits, Some(2048));
    assert_eq!(j.key_algorithm, "RSA-2048");
    assert!(!j.private);

    let ec =
        describe_jwk(&serde_json::json!({"kty":"EC","crv":"P-384","x":"AA","y":"AA"})).unwrap();
    assert_eq!(ec.key_algorithm, "ECDSA-P384");
    let okp = describe_jwk(&serde_json::json!({"kty":"OKP","crv":"Ed25519","x":"AA"})).unwrap();
    assert_eq!(okp.key_algorithm, "Ed25519");
    let pq = describe_jwk(&serde_json::json!({"kty":"AKP","alg":"ML-DSA-65","pub":"AA"})).unwrap();
    assert_eq!(pq.key_algorithm, "ML-DSA-65");
    assert!(pq.thumbprint.is_some());
    let oct = describe_jwk(&serde_json::json!({"kty":"oct","k": b64u(&[7u8; 16])})).unwrap();
    assert_eq!(oct.bits, Some(128));
    assert!(oct.private);
    assert!(oct.thumbprint.is_none(), "no hash of a secret is published");
    assert!(describe_jwk(&serde_json::json!({"keys": []})).is_none());
}

#[test]
fn algorithms_are_classified_by_family_and_key_size() {
    let a = |id: &str| algorithms::jose(id).unwrap();
    assert_eq!(
        classify(a("RS256"), Some(2048)).pqc,
        PqcStatus::ClassicalSecure
    );
    assert_eq!(
        classify(a("RS256"), Some(1024)).category,
        FindingCategory::ShortKeyLength
    );
    assert_eq!(
        classify(a("PS512"), None).category,
        FindingCategory::MissingPqc
    );
    assert_eq!(
        classify(a("ES256"), None).category,
        FindingCategory::MissingPqc
    );
    assert_eq!(classify(a("EdDSA"), None).pqc, PqcStatus::ClassicalSecure);
    let none = classify(a("none"), None);
    assert_eq!(none.category, FindingCategory::WeakAlgorithm);
    assert_eq!(none.severity, FindingSeverity::High);
    assert_eq!(classify(a("ML-DSA-44"), None).pqc, PqcStatus::PqcReady);
    assert_eq!(
        classify(a("HS256"), None).category,
        FindingCategory::ClassicalCrypto
    );
    assert_eq!(
        classify(a("HS512"), Some(256)).category,
        FindingCategory::ShortKeyLength
    );
    assert_eq!(classify(a("RSA1_5"), None).pqc, PqcStatus::ClassicalWeak);
    assert_eq!(classify(a("A256GCM"), None).pqc, PqcStatus::ClassicalSecure);
    // The base status is what the scanner reports without a key size.
    for j in algorithms::jose_algorithms() {
        assert_eq!(classify(j, None).pqc, base_pqc(j), "{}", j.jose);
    }
}

#[test]
fn jwks_files_yield_keys_algorithms_and_private_key_findings() {
    let jwks = serde_json::json!({"keys": [
        {"kty": "RSA", "kid": "sig-2024", "use": "sig", "alg": "RS256", "n": modulus(2048), "e": "AQAB"},
        {"kty": "RSA", "kid": "legacy", "use": "sig", "alg": "RS256", "n": modulus(1024), "e": "AQAB"},
        {"kty": "EC", "kid": "ec1", "crv": "P-256", "alg": "ES256", "x": "AA", "y": "AA"},
        {"kty": "RSA", "kid": "enc1", "use": "enc", "alg": "RSA-OAEP-256", "n": modulus(3072), "e": "AQAB"},
        {"kty": "OKP", "kid": "signer", "crv": "Ed25519", "x": "AA", "d": "c2VjcmV0LXNjYWxhcg"}
    ]});
    let fs = scan_text("config/jwks.json", &jwks.to_string());
    // Five keys, one private-key finding, four distinct algs.
    let keys: Vec<&Finding> = fs
        .iter()
        .filter(|f| {
            f.metadata.contains_key("key_id") && f.category != FindingCategory::HardcodedKey
        })
        .collect();
    assert_eq!(keys.len(), 5);
    let legacy = keys
        .iter()
        .find(|f| f.metadata.get("jose_kid").map(String::as_str) == Some("legacy"))
        .unwrap();
    assert_eq!(legacy.category, FindingCategory::ShortKeyLength);
    assert_eq!(legacy.asset.algorithm.as_deref(), Some("RSA-1024"));
    assert_eq!(legacy.metadata["key_type"], "public-key");
    let enc = keys
        .iter()
        .find(|f| f.metadata.get("jose_kid").map(String::as_str) == Some("enc1"))
        .unwrap();
    assert!(matches!(
        enc.asset.asset_type,
        CryptoAssetType::EncryptionKey
    ));
    // RS256 is classified by the weakest RSA key published for it.
    let rs = by_alg(&fs, "RS256")
        .into_iter()
        .find(|f| f.metadata["jose_context"] == "jwks" && !f.metadata.contains_key("key_id"))
        .unwrap();
    assert_eq!(rs.category, FindingCategory::ShortKeyLength);
    assert_eq!(rs.asset.algorithm.as_deref(), Some("SHA256withRSA"));
    // The private OKP key: flagged, value never recorded.
    let private: Vec<&Finding> = fs
        .iter()
        .filter(|f| f.category == FindingCategory::HardcodedKey)
        .collect();
    assert_eq!(private.len(), 1);
    let all = serde_json::to_string(&fs).unwrap();
    assert!(!all.contains("c2VjcmV0LXNjYWxhcg"));
    assert!(fs.iter().all(|f| f.asset.location.source_type == "code"));
}

#[test]
fn saved_discovery_documents_list_every_advertised_algorithm() {
    let doc = serde_json::json!({
        "issuer": "https://login.example.com/realms/prod",
        "jwks_uri": "https://login.example.com/realms/prod/protocol/openid-connect/certs",
        "id_token_signing_alg_values_supported": ["PS256", "RS256", "ES256", "EdDSA", "HS256", "none"],
        "id_token_encryption_alg_values_supported": ["RSA-OAEP", "ECDH-ES"],
        "id_token_encryption_enc_values_supported": ["A256GCM", "A128CBC-HS256"],
        "request_object_signing_alg_values_supported": ["RS256", "ML-DSA-65"]
    });
    let algs = discovery_algorithms(&doc);
    assert_eq!(algs[0].0, "PS256", "ID token signing list first");
    let rs = algs.iter().find(|(a, _)| a == "RS256").unwrap();
    assert_eq!(rs.1.len(), 2);
    let fs = scan_text(".well-known/openid-configuration", &doc.to_string());
    assert_eq!(fs.len(), algs.len());
    let none = &by_alg(&fs, "none")[0];
    assert_eq!(none.category, FindingCategory::WeakAlgorithm);
    assert_eq!(by_alg(&fs, "ML-DSA-65")[0].pqc_status, PqcStatus::PqcReady);
    assert_eq!(
        by_alg(&fs, "A128CBC-HS256")[0].asset.algorithm.as_deref(),
        Some("AES-128-CBC")
    );
    assert_eq!(
        by_alg(&fs, "PS256")[0].metadata["issuer"],
        "https://login.example.com/realms/prod"
    );
}

#[test]
fn library_configuration_is_read_per_library() {
    let cases: &[(&str, &str, &[&str])] = &[
        (
            "auth.js",
            "const jwt = require('jsonwebtoken');\nconst t = jwt.sign(p, key, { algorithm: 'RS256' });\njwt.verify(t, pub, { algorithms: ['RS256', 'HS256'] });\n",
            &["RS256", "HS256"],
        ),
        (
            "token.ts",
            "import { SignJWT, jwtVerify, importPKCS8 } from 'jose';\nconst k = await importPKCS8(pem, 'ES384');\nawait new SignJWT(c).setProtectedHeader({ alg: 'ES384' }).sign(k);\n",
            &["ES384"],
        ),
        (
            "auth.py",
            "import jwt\ntoken = jwt.encode(payload, key, algorithm=\"PS256\")\njwt.decode(token, key, algorithms=[\"PS256\", \"none\"])\nopts = dict(algorithm=None)\n",
            &["PS256", "none"],
        ),
        (
            "Tokens.java",
            "import com.auth0.jwt.algorithms.Algorithm;\nAlgorithm a = Algorithm.HMAC256(secret);\nAlgorithm b = Algorithm.RSA512(pub, priv);\nAlgorithm c = Algorithm.none();\n",
            &["HS256", "RS512", "none"],
        ),
        (
            "Jjwt.java",
            "import io.jsonwebtoken.Jwts;\nJwts.builder().signWith(key, SignatureAlgorithm.ES512);\nJwts.SIG.EdDSA;\n",
            &["ES512", "EdDSA"],
        ),
        (
            "Nimbus.java",
            "import com.nimbusds.jose.*;\nnew JWSHeader(JWSAlgorithm.PS384);\nnew JWEHeader(JWEAlgorithm.RSA_OAEP_256, EncryptionMethod.A256GCM);\n",
            &["PS384", "RSA-OAEP-256", "A256GCM"],
        ),
        (
            "main.go",
            "import \"github.com/golang-jwt/jwt/v5\"\nt := jwt.NewWithClaims(jwt.SigningMethodES256, c)\np := jwt.NewParser(jwt.WithValidMethods([]string{\"ES256\", \"RS256\"}))\n_ = jwt.UnsafeAllowNoneSignatureType\n",
            &["ES256", "RS256", "none"],
        ),
        (
            "Startup.cs",
            "using Microsoft.IdentityModel.Tokens;\nvar c = new SigningCredentials(key, SecurityAlgorithms.RsaSha256);\nValidAlgorithms = new[] { \"RS256\", \"ES256\" };\nvar e = new EncryptingCredentials(k, SecurityAlgorithms.RsaOAEP, SecurityAlgorithms.Aes256CbcHmacSha512);\n",
            &["RS256", "ES256", "RSA-OAEP", "A256CBC-HS512"],
        ),
        (
            "auth.rs",
            "use jsonwebtoken::{encode, Header, Algorithm};\nlet h = Header::new(Algorithm::EdDSA);\nlet v = Validation::new(Algorithm::RS384);\n",
            &["EdDSA", "RS384"],
        ),
        (
            "application.properties",
            "spring.security.oauth2.resourceserver.jwt.jws-algorithms=RS512\nspring.security.oauth2.resourceserver.jwt.issuer-uri=https://idp\n",
            &["RS512"],
        ),
        (
            ".env",
            "JWT_ALGORITHM=HS512\nJWT_SECRET_ENV=x\n",
            &["HS512"],
        ),
    ];
    for (file, text, want) in cases {
        let fs = scan_text(file, text);
        let mut got: Vec<String> = fs
            .iter()
            .filter_map(|f| f.metadata.get("jose_alg").cloned())
            .collect();
        got.sort();
        got.dedup();
        let mut want: Vec<String> = want.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(got, want, "{file}: {fs:#?}");
        assert!(fs
            .iter()
            .all(|f| f.metadata["jose_context"] == "library-config"));
        assert!(fs.iter().all(|f| f.asset.location.line.is_some()));
    }
    // The library is named when its import is in the file.
    let fs = scan_text("Tokens.java", cases[3].1);
    assert!(fs.iter().all(|f| f.metadata["jose_library"] == "java-jwt"));
}

#[test]
fn files_without_jose_context_and_non_jose_values_are_ignored() {
    // No JWT term in the file: an `algorithm` setting is not a JOSE one.
    assert!(scan_text(
        "zip.py",
        "compress(data, algorithm=\"none\")\nalgorithm = 'RS256'\n"
    )
    .is_empty());
    // JWT context, but `none` outside a token / signing line, and a
    // Python identifier that only looks like `none`.
    let fs = scan_text(
        "app.py",
        "import jwt\ncompression_algorithm = \"none\"\nalgo = dict(algorithm=None)\n",
    );
    assert!(fs.is_empty(), "{fs:#?}");
}

#[test]
fn literal_jwts_decode_only_the_header() {
    let header = b64u(br#"{"alg":"RS256","typ":"JWT","kid":"k1"}"#);
    let payload = b64u(br#"{"sub":"alice-secret-subject","role":"admin"}"#);
    let token = format!("{header}.{payload}.c2lnbmF0dXJlLWJ5dGVz");
    let none_tok = format!("{}.{payload}.", b64u(br#"{"alg":"none"}"#));
    let jwe = format!(
        "{}.ZW5j.aXY.Y2lwaGVy.dGFn",
        b64u(br#"{"alg":"RSA-OAEP-256","enc":"A256GCM"}"#)
    );
    let text = format!(
        "const t = \"{token}\";\nAuthorization: Bearer {none_tok}\nenc = '{jwe}'\nnot = \"eyJub3Rqc29u.abc.def\"\n"
    );
    let fs = scan_text("fixtures/requests.http.json", &text);
    let lit: Vec<&Finding> = fs
        .iter()
        .filter(|f| f.metadata["jose_context"] == "jwt-literal")
        .collect();
    let mut algs: Vec<&str> = lit
        .iter()
        .map(|f| f.metadata["jose_alg"].as_str())
        .collect();
    algs.sort();
    assert_eq!(algs, vec!["A256GCM", "RS256", "RSA-OAEP-256", "none"]);
    let rs = by_alg(&fs, "RS256")[0];
    assert_eq!(rs.category, FindingCategory::HardcodedKey);
    assert_eq!(rs.metadata["jose_kid"], "k1");
    assert_eq!(rs.metadata["jose_typ"], "JWT");
    assert_eq!(
        by_alg(&fs, "none")[0].category,
        FindingCategory::WeakAlgorithm
    );
    assert_eq!(by_alg(&fs, "A256GCM")[0].metadata["jose_form"], "jwe");
    // Neither the payload nor the token is ever echoed.
    let all = serde_json::to_string(&fs).unwrap();
    assert!(!all.contains("alice-secret-subject"));
    assert!(!all.contains(&payload));
    assert!(!all.contains(&token));
    assert_eq!(compact_header("a.b"), None);
}

/// A loopback HTTP server answering `path -> body` (JSON, else 404); the
/// routes are built from the server's own base URL.
async fn serve(routes: impl FnOnce(&str) -> Vec<(String, String)>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    let routes = routes(&base);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = l.accept().await else {
                return;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).to_string();
                let path = req.split_whitespace().nth(1).unwrap_or("/").to_string();
                let (status, body) = match routes.iter().find(|(p, _)| *p == path) {
                    Some((_, b)) => ("200 OK", b.clone()),
                    None => ("404 Not Found", "{}".to_string()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    base
}

#[tokio::test]
async fn oidc_issuers_are_fetched_with_their_jwks() {
    let jwks = serde_json::json!({"keys": [
        {"kty": "RSA", "kid": "rsa1", "use": "sig", "alg": "RS256", "n": modulus(2048), "e": "AQAB"},
        {"kty": "EC", "kid": "ec1", "use": "sig", "alg": "ES256", "crv": "P-256", "x": "AA", "y": "AA"}
    ]});
    let issuer = serve(|base| {
        let doc = serde_json::json!({
            "issuer": base,
            "jwks_uri": format!("{base}/jwks"),
            "id_token_signing_alg_values_supported": ["RS256", "ES256", "none"],
            "id_token_encryption_alg_values_supported": ["RSA-OAEP-256"],
            "id_token_encryption_enc_values_supported": ["A256GCM"]
        });
        vec![
            (
                "/.well-known/openid-configuration".to_string(),
                doc.to_string(),
            ),
            ("/jwks".to_string(), jwks.to_string()),
        ]
    })
    .await;

    // Plain HTTP is refused unless allowed.
    let strict = JoseScanner::new(JoseScannerConfig::default());
    let r = strict
        .scan(&ScanTarget::oidc_issuer(&issuer))
        .await
        .unwrap();
    assert!(matches!(r.status, ScanStatus::Failed));
    assert!(r.error.unwrap().contains("only https://"));

    let scanner = JoseScanner::new(JoseScannerConfig {
        allow_http: true,
        timeout_secs: 5,
        ..Default::default()
    });
    let r = scanner
        .scan(&ScanTarget::oidc_issuer(&format!("{issuer}/")))
        .await
        .unwrap();
    assert!(matches!(r.status, ScanStatus::Completed), "{:?}", r.error);
    let fs = r.findings;
    assert!(fs.iter().all(|f| f.metadata["source"] == "oidc-issuer"));
    assert!(fs.iter().all(|f| f.asset.location.path == issuer));
    assert!(fs
        .iter()
        .all(|f| f.asset.location.source_type == "oidc_issuer"));
    let rs = by_alg(&fs, "RS256")
        .into_iter()
        .find(|f| f.metadata.contains_key("jose_field"))
        .unwrap();
    assert_eq!(
        rs.asset.key_length,
        Some(2048),
        "RS256 goes by the RSA key size"
    );
    assert_eq!(rs.category, FindingCategory::MissingPqc);
    assert_eq!(
        by_alg(&fs, "none")
            .into_iter()
            .find(|f| f.metadata.contains_key("jose_field"))
            .unwrap()
            .severity,
        FindingSeverity::High
    );
    assert!(!by_alg(&fs, "A256GCM").is_empty());
    let keys: Vec<&Finding> = fs
        .iter()
        .filter(|f| f.metadata.contains_key("key_id"))
        .collect();
    assert_eq!(keys.len(), 2);
    assert!(keys
        .iter()
        .all(|k| k.metadata["key_id"].starts_with("jwk-thumbprint:")));
    assert!(keys
        .iter()
        .all(|k| k.metadata["jwks_uri"] == format!("{issuer}/jwks")));
}

#[tokio::test]
async fn code_directories_are_walked() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(dir.path().join("src")).unwrap();
    std::fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
    std::fs::write(
        dir.path().join("src/auth.py"),
        "import jwt\njwt.decode(t, k, algorithms=[\"ES256\"])\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("node_modules/x/index.js"),
        "jwt.verify(t, k, { algorithms: ['HS256'] })\n",
    )
    .unwrap();
    let s = JoseScanner::new(JoseScannerConfig::default());
    let r = s
        .scan(&ScanTarget::code_directory(&dir.path().to_string_lossy()))
        .await
        .unwrap();
    assert_eq!(r.findings.len(), 1, "{:#?}", r.findings);
    assert_eq!(r.findings[0].asset.location.path, "src/auth.py");
    assert!(s.supports(&TargetType::OidcIssuer));
    assert!(!s.supports(&TargetType::TlsEndpoint));
}
