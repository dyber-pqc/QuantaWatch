//! Agentless cloud connectors — discover cryptographic assets directly from
//! cloud provider APIs: AWS (KMS, ACM, Private CA, ELBv2 listeners, CloudFront
//! distributions) via SigV4, Azure (Key Vault, Application Gateway listeners
//! and the certificates they hold) via OAuth, GCP (Cloud KMS, load-balancer
//! SSL policies and target proxies).
//!
//! Network calls are thin; parsing and PQC classification live in pure
//! functions (`*_pqc`, `*_rows`) unit-tested against fixtures shaped like the
//! providers' documented API responses.
//!
//! Credentials are read from the environment. If they are absent or the API is
//! unreachable the connector logs and returns an empty inventory, so a
//! misconfigured connector never breaks a sync.

use base64::Engine;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use qw_scanner::PqcStatus;
use qw_store::AssetRow;

use crate::config::ConnectorConfig;

type HmacSha256 = Hmac<Sha256>;

/// Map a cloud key spec / algorithm to a PQC status. All classical asymmetric
/// algorithms are quantum-vulnerable; symmetric/PQC ones are safe.
pub fn key_spec_to_pqc(spec: &str) -> PqcStatus {
    let s = spec.to_uppercase();
    if s.contains("ML_KEM")
        || s.contains("ML_DSA")
        || s.contains("MLKEM")
        || s.contains("MLDSA")
        || s.contains("KYBER")
        || s.contains("DILITHIUM")
    {
        PqcStatus::PqcReady
    } else if s.contains("RSA")
        || s.contains("ECC")
        || s.contains("EC_")
        || s.contains("ECDSA")
        || s.contains("SECP")
        || s.contains("NIST")
    {
        PqcStatus::ClassicalSecure
    } else if s.contains("SYMMETRIC")
        || s.contains("AES")
        || s.contains("HMAC")
        || s.contains("OCT")
    {
        // Symmetric keys are quantum-resistant at adequate sizes.
        PqcStatus::PqcReady
    } else {
        PqcStatus::Unknown
    }
}

fn hmac(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("hmac key");
    m.update(msg);
    m.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Compute an AWS SigV4 `Authorization` header for a POST request.
/// Verified against AWS's official example test vector (see tests).
#[allow(clippy::too_many_arguments)] // SigV4 inputs are fixed by the AWS spec
pub fn sigv4_authorization(
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    host: &str,
    amz_target: &str,
    amz_date: &str, // YYYYMMDDT HHMMSSZ
    body: &str,
) -> String {
    let canonical_headers = format!(
        "content-type:application/x-amz-json-1.1\nhost:{host}\nx-amz-date:{amz_date}\n{}x-amz-target:{amz_target}\n",
        token_header(session_token)
    );
    sigv4_sign(
        access_key,
        secret_key,
        region,
        service,
        amz_date,
        "POST",
        "/",
        "",
        body,
        &canonical_headers,
        &signed_headers(
            "content-type;host;x-amz-date",
            session_token,
            ";x-amz-target",
        ),
    )
}

/// SigV4 for the AWS *Query* protocol (form-encoded POST, XML response) used
/// by ELBv2, EC2, IAM... Shares the signing core with the JSON variant above.
#[allow(clippy::too_many_arguments)] // SigV4 inputs are fixed by the AWS spec
pub fn sigv4_query_authorization(
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    host: &str,
    amz_date: &str,
    body: &str,
) -> String {
    let canonical_headers = format!(
        "content-type:application/x-www-form-urlencoded; charset=utf-8\nhost:{host}\nx-amz-date:{amz_date}\n{}",
        token_header(session_token)
    );
    sigv4_sign(
        access_key,
        secret_key,
        region,
        service,
        amz_date,
        "POST",
        "/",
        "",
        body,
        &canonical_headers,
        &signed_headers("content-type;host;x-amz-date", session_token, ""),
    )
}

/// Canonical (sorted, RFC 3986-encoded) query string. Used both to build the
/// request URL and to sign it, so the two can never disagree.
fn canonical_query(params: &[(&str, &str)]) -> String {
    let mut enc: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (urlencode(k), urlencode(v)))
        .collect();
    enc.sort();
    enc.iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// SigV4 for a body-less GET against an AWS *REST* API (e.g. CloudFront's
/// `GET /2020-05-31/distribution`). `path` must already be URI-safe.
/// Verified against the AWS SigV4 test-suite `get-vanilla*` vectors (see tests).
#[allow(clippy::too_many_arguments)] // SigV4 inputs are fixed by the AWS spec
pub fn sigv4_get_authorization(
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    region: &str,
    service: &str,
    host: &str,
    path: &str,
    params: &[(&str, &str)],
    amz_date: &str,
) -> String {
    let canonical_headers = format!(
        "host:{host}\nx-amz-date:{amz_date}\n{}",
        token_header(session_token)
    );
    sigv4_sign(
        access_key,
        secret_key,
        region,
        service,
        amz_date,
        "GET",
        path,
        &canonical_query(params),
        "",
        &canonical_headers,
        &signed_headers("host;x-amz-date", session_token, ""),
    )
}

/// The canonical `x-amz-security-token` header line for temporary (STS)
/// credentials, or nothing. It sorts directly after `x-amz-date` in every
/// request shape signed here, and is signed like the other headers.
fn token_header(session_token: Option<&str>) -> String {
    match session_token {
        Some(t) => format!("x-amz-security-token:{}\n", t.trim()),
        None => String::new(),
    }
}

/// Signed-header list with `x-amz-security-token` inserted (when present)
/// between the headers that sort before it and those that sort after it.
fn signed_headers(before: &str, session_token: Option<&str>, after: &str) -> String {
    let token = if session_token.is_some() {
        ";x-amz-security-token"
    } else {
        ""
    };
    format!("{before}{token}{after}")
}

/// AWS credentials for the connector: a long-lived access key pair, or
/// temporary STS credentials (access key, secret key and session token, as
/// issued by `sts:AssumeRole`, IAM Identity Center or an instance role).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct AwsCredentials {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl AwsCredentials {
    /// Read `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and the optional
    /// `AWS_SESSION_TOKEN` through `var` (the environment in production).
    /// An empty session token counts as absent.
    pub(crate) fn from_vars(var: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let access_key = var("AWS_ACCESS_KEY_ID").filter(|v| !v.trim().is_empty())?;
        let secret_key = var("AWS_SECRET_ACCESS_KEY").filter(|v| !v.trim().is_empty())?;
        let session_token = var("AWS_SESSION_TOKEN")
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());
        Some(Self {
            access_key: access_key.trim().to_string(),
            secret_key: secret_key.trim().to_string(),
            session_token,
        })
    }

    pub(crate) fn from_env() -> Option<Self> {
        Self::from_vars(|k| std::env::var(k).ok())
    }

    fn token(&self) -> Option<&str> {
        self.session_token.as_deref()
    }
}

/// Add `X-Amz-Security-Token` to a request signed with temporary credentials.
fn with_token(req: reqwest::RequestBuilder, creds: &AwsCredentials) -> reqwest::RequestBuilder {
    match creds.token() {
        Some(t) => req.header("X-Amz-Security-Token", t),
        None => req,
    }
}

#[allow(clippy::too_many_arguments)]
fn sigv4_sign(
    access_key: &str,
    secret_key: &str,
    region: &str,
    service: &str,
    amz_date: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    body: &str,
    canonical_headers: &str,
    signed_headers: &str,
) -> String {
    let date = &amz_date[..8];
    let payload_hash = sha256_hex(body.as_bytes());
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );

    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical_request.as_bytes())
    );

    let k_date = hmac(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    let k_signing = hmac(&k_service, b"aws4_request");
    let signature = hex::encode(hmac(&k_signing, string_to_sign.as_bytes()));

    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    )
}

/// Dispatch to the right cloud connector.
pub async fn discover(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    match c.connector_type.as_str() {
        "aws" => discover_aws(client, c).await,
        "azure" => discover_azure(client, c).await,
        "gcp" => discover_gcp(client, c).await,
        "kubernetes" | "k8s" => discover_kubernetes(client, c).await,
        "redfish" => crate::redfish::discover(client, c).await,
        _ => Vec::new(), // generic handled by endpoint-list expansion
    }
}

/// Connectors that make their own API calls (vs. an endpoint list to TLS-scan).
pub fn is_api_connector(connector_type: &str) -> bool {
    matches!(
        connector_type,
        "aws" | "azure" | "gcp" | "kubernetes" | "k8s" | "redfish"
    ) || crate::connectors::handles(connector_type)
}

// ---- Kubernetes: agentless, API-first discovery -------------------------------

/// Parse a Kubernetes `SecretList` for `kubernetes.io/tls` secrets, returning
/// `(namespace/name, cert-PEM-bytes)` for each.
fn parse_tls_secrets(json: &serde_json::Value) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for item in json["items"].as_array().cloned().unwrap_or_default() {
        if item["type"].as_str() != Some("kubernetes.io/tls") {
            continue;
        }
        let ns = item["metadata"]["namespace"].as_str().unwrap_or("default");
        let name = item["metadata"]["name"].as_str().unwrap_or("tls");
        // data["tls.crt"] is base64-encoded PEM.
        if let Some(b64) = item["data"]["tls.crt"].as_str() {
            if let Ok(pem) = base64::engine::general_purpose::STANDARD.decode(b64) {
                out.push((format!("{ns}/{name}"), pem));
            }
        }
    }
    out
}

/// Parse an `IngressList` for the TLS host names it terminates.
fn parse_ingress_hosts(json: &serde_json::Value) -> Vec<String> {
    let mut hosts = Vec::new();
    for item in json["items"].as_array().cloned().unwrap_or_default() {
        for tls in item["spec"]["tls"].as_array().cloned().unwrap_or_default() {
            for h in tls["hosts"].as_array().cloned().unwrap_or_default() {
                if let Some(h) = h.as_str() {
                    hosts.push(h.to_string());
                }
            }
        }
    }
    hosts
}

/// How to verify TLS to the Kubernetes API server. Real clusters present a
/// self-signed cert from the cluster CA, which the default web roots reject.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum K8sTls {
    /// Trust this CA bundle (PEM) — the correct production setting.
    Ca(Vec<u8>),
    /// Skip verification entirely. Opt-in via the `insecure` tag; dev only.
    Insecure,
    /// Use the shared client's system/web roots (e.g. a publicly-trusted API,
    /// or the test mock over plain HTTP).
    SystemRoots,
}

/// Decide how to verify the API server: an explicit `ca_cert:<path>` tag, the
/// `insecure` tag, the in-cluster CA file, or (last) system roots.
pub(crate) fn k8s_tls_mode(c: &ConnectorConfig) -> K8sTls {
    if c.tags
        .iter()
        .any(|t| t == "insecure" || t == "insecure_skip_tls_verify")
    {
        return K8sTls::Insecure;
    }
    if let Some(path) = c.tags.iter().find_map(|t| t.strip_prefix("ca_cert:")) {
        match std::fs::read(path) {
            Ok(pem) => return K8sTls::Ca(pem),
            Err(e) => {
                tracing::warn!(path, error = %e, "kubernetes: ca_cert unreadable; trying in-cluster CA")
            }
        }
    }
    if let Ok(pem) = std::fs::read("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt") {
        return K8sTls::Ca(pem);
    }
    K8sTls::SystemRoots
}

/// Build an HTTP client that trusts the cluster CA. Any failure falls back to
/// `shared` so discovery degrades rather than breaks.
pub(crate) fn build_k8s_client(mode: &K8sTls, shared: &reqwest::Client) -> reqwest::Client {
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15));
    let built = match mode {
        K8sTls::SystemRoots => return shared.clone(),
        K8sTls::Insecure => {
            tracing::warn!(
                "kubernetes: TLS verification DISABLED (insecure tag) — use ca_cert in production"
            );
            builder.danger_accept_invalid_certs(true).build()
        }
        K8sTls::Ca(pem) => match reqwest::Certificate::from_pem_bundle(pem) {
            Ok(certs) => {
                let mut b = builder;
                for cert in certs {
                    b = b.add_root_certificate(cert);
                }
                b.build()
            }
            Err(e) => {
                tracing::warn!(error = %e, "kubernetes: CA PEM did not parse; using system roots");
                return shared.clone();
            }
        },
    };
    built.unwrap_or_else(|e| {
        tracing::warn!(error = %e, "kubernetes: client build failed; using system roots");
        shared.clone()
    })
}

/// Resolve the API server URL and bearer token for the cluster. In-cluster,
/// both come from the mounted service account; otherwise from config + env.
pub(crate) fn k8s_credentials(c: &ConnectorConfig) -> Option<(String, String)> {
    // API server: connector endpoint, else the in-cluster env vars.
    let api = c.endpoints.first().cloned().or_else(|| {
        let host = std::env::var("KUBERNETES_SERVICE_HOST").ok()?;
        let port = std::env::var("KUBERNETES_SERVICE_PORT").unwrap_or_else(|_| "443".into());
        Some(format!("https://{host}:{port}"))
    })?;
    // Token: env var (name may be given in a `token_env:<VAR>` tag), else the
    // in-cluster service-account token file.
    let token_env = c
        .tags
        .iter()
        .find_map(|t| t.strip_prefix("token_env:"))
        .unwrap_or("KUBE_TOKEN");
    let token = std::env::var(token_env).ok().or_else(|| {
        std::fs::read_to_string("/var/run/secrets/kubernetes.io/serviceaccount/token").ok()
    })?;
    Some((
        api.trim_end_matches('/').to_string(),
        token.trim().to_string(),
    ))
}

/// Kubernetes: discover TLS certificates (from `kubernetes.io/tls` secrets) and
/// TLS-terminating Ingress hosts, straight from the cluster API — no agent, no
/// probe. No-ops gracefully when the cluster is unreachable or unconfigured.
async fn discover_kubernetes(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let Some((api, token)) = k8s_credentials(c) else {
        tracing::warn!(connector = %c.name, "kubernetes: no API server / token; skipping");
        return Vec::new();
    };
    // A cluster's API server uses its own CA, which the default web roots reject;
    // build a client that trusts it.
    let http = build_k8s_client(&k8s_tls_mode(c), client);
    let get = |path: &str| {
        http.get(format!("{api}{path}"))
            .header("Authorization", format!("Bearer {token}"))
            .send()
    };

    let mut out = Vec::new();

    // 1. TLS secrets -> classified certificates.
    if let Ok(resp) = get("/api/v1/secrets?fieldSelector=type=kubernetes.io/tls").await {
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            for (name, pem) in parse_tls_secrets(&json) {
                let (pqc, algo, address) = match qw_scanner::classify_cert(&pem) {
                    Some(s) => (s.pqc_status.to_string(), s.algorithm, s.subject),
                    None => ("unknown".into(), "unparsed".into(), name.clone()),
                };
                let mut tags = c.tags.clone();
                tags.push(format!("secret:{name}"));
                tags.push(format!("algo:{algo}"));
                // Fingerprints, so the CBOM correlates this certificate with
                // the same one served on a TLS endpoint or held elsewhere.
                let id = qw_scanner::certinfo::cert_metadata(&pem);
                for key in ["cert_sha256", "spki_sha256"] {
                    if let Some(v) = id.get(key) {
                        tags.push(format!("{key}:{v}"));
                    }
                }
                out.push(AssetRow {
                    id: format!("k8s-tls-{}", name.replace('/', "-")),
                    kind: "certificate".into(),
                    address,
                    environment: c.environment.clone(),
                    tags,
                    pqc_status: pqc,
                    tls_version: None,
                    last_scanned: Some(chrono::Utc::now()),
                    source: "kubernetes".into(),
                });
            }
        }
    }

    // 2. Ingress TLS hosts -> endpoints (scanned by the TLS pipeline).
    if let Ok(resp) = get("/apis/networking.k8s.io/v1/ingresses").await {
        if let Ok(json) = resp.json::<serde_json::Value>().await {
            for host in parse_ingress_hosts(&json) {
                out.push(AssetRow {
                    id: format!("k8s-ingress-{host}"),
                    kind: "tls_endpoint".into(),
                    address: format!("{host}:443"),
                    environment: c.environment.clone(),
                    tags: c.tags.clone(),
                    pqc_status: "unknown".into(),
                    tls_version: None,
                    last_scanned: None,
                    source: "kubernetes".into(),
                });
            }
        }
    }

    // 3. cert-manager Certificates / Issuers (nothing when the CRDs are absent).
    if crate::connectors::cert_manager::enabled_for_kubernetes(c) {
        out.extend(crate::connectors::cert_manager::discover_with(&http, &api, &token, c).await);
    }

    tracing::info!(connector = %c.name, discovered = out.len(), "Kubernetes connector");
    out
}

#[cfg(test)]
mod k8s_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_tls_secrets_and_ignores_non_tls() {
        // "aGk=" is base64("hi") — not a real cert, but exercises the decode.
        let list = json!({
            "items": [
                {
                    "type": "kubernetes.io/tls",
                    "metadata": {"namespace": "prod", "name": "checkout-cert"},
                    "data": {"tls.crt": "aGk=", "tls.key": "c2VjcmV0"}
                },
                {
                    "type": "Opaque",
                    "metadata": {"namespace": "prod", "name": "some-config"},
                    "data": {"foo": "YmFy"}
                }
            ]
        });
        let secrets = parse_tls_secrets(&list);
        assert_eq!(secrets.len(), 1, "only the kubernetes.io/tls secret");
        assert_eq!(secrets[0].0, "prod/checkout-cert");
        assert_eq!(secrets[0].1, b"hi");
    }

    #[test]
    fn parses_ingress_tls_hosts() {
        let list = json!({
            "items": [
                {"spec": {"tls": [
                    {"hosts": ["checkout.example.com", "www.example.com"]},
                    {"hosts": ["api.example.com"]}
                ]}},
                {"spec": {"rules": [{"host": "no-tls.example.com"}]}}
            ]
        });
        let hosts = parse_ingress_hosts(&list);
        assert_eq!(
            hosts,
            vec!["checkout.example.com", "www.example.com", "api.example.com"]
        );
    }

    #[test]
    fn empty_or_malformed_lists_yield_nothing() {
        assert!(parse_tls_secrets(&json!({})).is_empty());
        assert!(parse_ingress_hosts(&json!({"items": "not-an-array"})).is_empty());
    }

    #[test]
    fn credentials_require_api_and_token() {
        // No endpoints, no in-cluster env, no token -> None (skips gracefully).
        std::env::remove_var("KUBERNETES_SERVICE_HOST");
        std::env::remove_var("KUBE_TOKEN");
        let c = ConnectorConfig {
            name: "k".into(),
            connector_type: "kubernetes".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: vec![],
        };
        assert!(k8s_credentials(&c).is_none());
    }

    // A real self-signed CA cert, for exercising the CA-trust path.
    const TEST_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\n\
MIIDFTCCAf2gAwIBAgIUD1HRMBH5R1xtTQH47JRyk8ByGpkwDQYJKoZIhvcNAQEL\n\
BQAwGjEYMBYGA1UEAwwPVGVzdCBDbHVzdGVyIENBMB4XDTI2MDcxOTExMzU1OFoX\n\
DTM2MDcxNjExMzU1OFowGjEYMBYGA1UEAwwPVGVzdCBDbHVzdGVyIENBMIIBIjAN\n\
BgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyOnlSQiFIK6DYVbyEa4TjojX0akE\n\
z2KrdDyjhn36XWShO+C6gl/ttO/JODMzXiGh4tZJur0l48776eqwjw+YoABLfACn\n\
lkrJZGqoqNFPCW+b9LX4tzileXlFqV1BhJw2wj2vaphpptrj8hJDUKHdFMG6eq8i\n\
5UZkO26/aq6xvhDJjZPy4vBeaKLZ7C1AfAGVJx7esoP4eelwhNKaJLK3h6cQj4QG\n\
gtKAjUJPEKn1fyM5/u4SjdKD4ZliyGDG3XfRxGHZBjxObXRVHDHwJMWOvqwjYROL\n\
sSevEEdMvNjGTrNUlFWUGaGhMt7wGqPj7HF0wFD1ZdlLrf/EYVkXjwUbBwIDAQAB\n\
o1MwUTAdBgNVHQ4EFgQUjTokHADF9rW2Ar8EP7SoFs79C10wHwYDVR0jBBgwFoAU\n\
jTokHADF9rW2Ar8EP7SoFs79C10wDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0B\n\
AQsFAAOCAQEATomN+Gebo6XeOHbcjL4YpgzjN2H1MXA4Xn8mSvJl70//dE4Dgqjk\n\
dPYaj6L3EXxKacoKvbv/y3OJT2JCMyj5/ThMuDTeg+5wIUQZ6q9tE5Bh4k5sCiGh\n\
2OrYvB749o5bp+Ety8BYXVHhdLF1O53LTYq06SVSVN4plx2U0gPZFc+osvU5ZLEE\n\
WeFl4vVkY7CSuRM73x81akfRkvcs1Ip4lngMKaAK1eDIQqQ/tM5wCnYo4wu5br3o\n\
sJLSvYeWo4wsir4nrbyDCrhgfE5W3dGCC5enlCZxaUvZsZjFr92m99LoLJOCjfWT\n\
O91JZXXhjXF9iyUT7C1fJoyohb8sKcEcpA==\n\
-----END CERTIFICATE-----\n";

    fn conn(tags: Vec<&str>) -> ConnectorConfig {
        ConnectorConfig {
            name: "k".into(),
            connector_type: "kubernetes".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: tags.into_iter().map(String::from).collect(),
        }
    }

    #[test]
    fn tls_mode_insecure_tag() {
        assert_eq!(k8s_tls_mode(&conn(vec!["insecure"])), K8sTls::Insecure);
        assert_eq!(
            k8s_tls_mode(&conn(vec!["insecure_skip_tls_verify"])),
            K8sTls::Insecure
        );
    }

    #[test]
    fn tls_mode_ca_file_and_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let ca = dir.path().join("ca.crt");
        std::fs::write(&ca, TEST_CA_PEM).unwrap();
        // Readable CA file -> Ca(bytes).
        let tag = format!("ca_cert:{}", ca.display());
        assert!(matches!(k8s_tls_mode(&conn(vec![&tag])), K8sTls::Ca(_)));
        // Missing CA file + no in-cluster file -> falls back to system roots.
        assert_eq!(
            k8s_tls_mode(&conn(vec!["ca_cert:/nonexistent/ca.crt"])),
            K8sTls::SystemRoots
        );
    }

    #[test]
    fn builds_a_client_that_trusts_the_cluster_ca() {
        let shared = reqwest::Client::new();
        // A valid CA bundle builds a dedicated client (does not fall back).
        let _c = build_k8s_client(&K8sTls::Ca(TEST_CA_PEM.as_bytes().to_vec()), &shared);
        // Insecure and system-roots modes also produce a usable client.
        let _i = build_k8s_client(&K8sTls::Insecure, &shared);
        let _s = build_k8s_client(&K8sTls::SystemRoots, &shared);
    }

    #[test]
    fn malformed_ca_falls_back_to_shared() {
        let shared = reqwest::Client::new();
        // Should not panic; falls back to the shared client.
        let _c = build_k8s_client(&K8sTls::Ca(b"not a cert".to_vec()), &shared);
    }

    #[test]
    fn credentials_from_endpoint_and_token_env() {
        std::env::set_var("QW_TEST_KUBE_TOKEN", "tok123");
        let c = ConnectorConfig {
            name: "k".into(),
            connector_type: "kubernetes".into(),
            environment: "prod".into(),
            endpoints: vec!["https://10.0.0.1:6443/".into()],
            tags: vec!["token_env:QW_TEST_KUBE_TOKEN".into()],
        };
        let (api, token) = k8s_credentials(&c).expect("creds");
        std::env::remove_var("QW_TEST_KUBE_TOKEN");
        assert_eq!(api, "https://10.0.0.1:6443", "trailing slash trimmed");
        assert_eq!(token, "tok123");
    }
}

/// GCP: Cloud KMS crypto keys under the configured key rings (endpoints of the
/// form `projects/<p>/locations/<l>/keyRings/<kr>`; IAM
/// `cloudkms.cryptoKeys.list`), plus load-balancer TLS (SSL policies and
/// target HTTPS / SSL proxies) for every project named by a `project:<id>` tag
/// or an endpoint path. Bearer token from env (a real impl would mint one from
/// a service account; here provide GCP_ACCESS_TOKEN).
async fn discover_gcp(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let Ok(token) = std::env::var("GCP_ACCESS_TOKEN") else {
        tracing::warn!(connector = %c.name, "GCP_ACCESS_TOKEN not set; skipping");
        return Vec::new();
    };
    let mut out = Vec::new();
    for key_ring in c.endpoints.iter().filter(|e| e.contains("/keyRings/")) {
        // endpoints[] are key-ring resource paths, e.g.
        // projects/<p>/locations/<l>/keyRings/<kr>
        let url = format!(
            "https://cloudkms.googleapis.com/v1/{}/cryptoKeys",
            key_ring.trim_matches('/')
        );
        if let Ok(r) = client
            .get(&url)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
        {
            if let Ok(json) = r.json::<serde_json::Value>().await {
                for k in json["cryptoKeys"].as_array().cloned().unwrap_or_default() {
                    let name = k["name"].as_str().unwrap_or_default().to_string();
                    let algo = k["versionTemplate"]["algorithm"]
                        .as_str()
                        .unwrap_or("UNKNOWN")
                        .to_string();
                    let short = name.rsplit('/').next().unwrap_or("key").to_string();
                    out.push(AssetRow {
                        id: format!("gcp-kms-{short}"),
                        kind: "kms_key".into(),
                        address: name,
                        environment: c.environment.clone(),
                        tags: {
                            let mut t = c.tags.clone();
                            t.push(format!("algo:{algo}"));
                            t
                        },
                        pqc_status: key_spec_to_pqc(&algo).to_string(),
                        tls_version: None,
                        last_scanned: Some(chrono::Utc::now()),
                        source: "gcp".into(),
                    });
                }
            }
        }
    }
    for project in gcp_projects(c) {
        out.extend(discover_gcp_lb(client, &token, &project, c).await);
    }
    tracing::info!(connector = %c.name, discovered = out.len(), "GCP Cloud KMS/load-balancer connector");
    out
}

/// Projects to inventory: `project:<id>` tags, then the `projects/<id>/...`
/// prefix of each endpoint (deduplicated, order kept).
fn gcp_projects(c: &ConnectorConfig) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let tagged = c.tags.iter().filter_map(|t| t.strip_prefix("project:"));
    let from_paths = c.endpoints.iter().filter_map(|e| {
        let mut segs = e.trim_matches('/').split('/');
        (segs.next() == Some("projects"))
            .then(|| segs.next())
            .flatten()
    });
    for p in tagged.chain(from_paths) {
        let p = p.trim();
        if !p.is_empty() && !out.iter().any(|x| x == p) {
            out.push(p.to_string());
        }
    }
    out
}

/// Every resource in a Compute list or aggregatedList response: `items` is an
/// array for `list`, and a `{scope: {<key>: [...]}}` map for `aggregatedList`.
fn gcp_items(json: &serde_json::Value, key: &str) -> Vec<serde_json::Value> {
    match &json["items"] {
        serde_json::Value::Array(a) => a.clone(),
        serde_json::Value::Object(scopes) => scopes
            .values()
            .filter_map(|s| s[key].as_array())
            .flatten()
            .cloned()
            .collect(),
        _ => Vec::new(),
    }
}

/// GET every page of a Compute list / aggregatedList. A failure returns what
/// was collected so far (possibly nothing) and never aborts the connector.
async fn gcp_list_all(
    client: &reqwest::Client,
    token: &str,
    url: &str,
    key: &str,
) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let mut page: Option<String> = None;
    for _ in 0..20 {
        let mut req = client
            .get(url)
            .header("Authorization", format!("Bearer {token}"));
        if let Some(p) = &page {
            req = req.query(&[("pageToken", p.as_str())]);
        }
        let Ok(r) = req.send().await else {
            break;
        };
        if !r.status().is_success() {
            tracing::warn!(url, status = %r.status(), "GCP Compute list failed");
            break;
        }
        let Ok(json) = r.json::<serde_json::Value>().await else {
            break;
        };
        out.extend(gcp_items(&json, key));
        page = json["nextPageToken"]
            .as_str()
            .filter(|t| !t.is_empty())
            .map(str::to_string);
        if page.is_none() {
            break;
        }
    }
    out
}

/// Load-balancer TLS for one project.
///
/// IAM (all included in `roles/compute.viewer`):
/// `compute.sslPolicies.list` (aggregated sslPolicies),
/// `compute.targetHttpsProxies.list` (aggregated targetHttpsProxies) and
/// `compute.targetSslProxies.list` (global targetSslProxies). If the policy
/// list is denied, proxies that reference a custom policy are emitted as
/// `Unknown` rather than guessed.
async fn discover_gcp_lb(
    client: &reqwest::Client,
    token: &str,
    project: &str,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let base = format!(
        "https://compute.googleapis.com/compute/v1/projects/{}",
        urlencode(project)
    );
    let policies = gcp_list_all(
        client,
        token,
        &format!("{base}/aggregated/sslPolicies"),
        "sslPolicies",
    )
    .await;
    let https = gcp_list_all(
        client,
        token,
        &format!("{base}/aggregated/targetHttpsProxies"),
        "targetHttpsProxies",
    )
    .await;
    let ssl = gcp_list_all(
        client,
        token,
        &format!("{base}/global/targetSslProxies"),
        "targetSslProxies",
    )
    .await;
    gcp_lb_rows(
        &policies,
        &https,
        &ssl,
        project,
        c,
        chrono::Utc::now().date_naive(),
    )
}

/// Classify a GCP load-balancer SSL policy.
///
/// Google Cloud load balancers negotiate the hybrid `X25519MLKEM768` group
/// with clients that offer it over TLS 1.3, under any profile / minimum TLS
/// version, controlled per policy by `postQuantumKeyExchange`:
/// `ENABLED` (on), `DEFAULT` (on "since October 2026"; also what applies when
/// no SSL policy is attached) and `DEFERRED` (off until October 2027). It only
/// covers client-to-load-balancer connections:
///   <https://docs.cloud.google.com/load-balancing/docs/ssl-policies-concepts>
///   <https://docs.cloud.google.com/compute/docs/reference/rest/v1/sslPolicies>
///
/// To stay conservative about the rollout month, `DEFAULT` (or an absent
/// field) counts as on from 2026-11-01 and `DEFERRED` from 2027-11-01.
/// `RESTRICTED` and `FIPS_202205` exclude TLS 1.0/1.1 suites, so their
/// effective floor is TLS 1.2 whatever `minTlsVersion` says. A floor below
/// TLS 1.2, or a 3DES custom feature, is `ClassicalWeak` (as for ELBv2).
pub fn gcp_ssl_policy_pqc(
    profile: &str,
    min_tls: &str,
    custom_features: &[&str],
    post_quantum: Option<&str>,
    today: chrono::NaiveDate,
) -> (PqcStatus, &'static str) {
    let mut floor = match min_tls {
        "TLS_1_3" => 3,
        "TLS_1_2" => 2,
        "TLS_1_1" => 1,
        _ => 0, // TLS_1_0 and the API default
    };
    if matches!(profile, "RESTRICTED" | "FIPS_202205") {
        floor = floor.max(2);
    }
    let label = ["TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"][floor];
    if floor < 2 || (profile == "CUSTOM" && custom_features.iter().any(|f| f.contains("3DES"))) {
        return (PqcStatus::ClassicalWeak, label);
    }
    let on_from = |y, m| today >= chrono::NaiveDate::from_ymd_opt(y, m, 1).expect("valid date");
    let pq = match post_quantum.unwrap_or("DEFAULT") {
        "ENABLED" => true,
        "DEFAULT" | "" | "POST_QUANTUM_KEY_EXCHANGE_UNSPECIFIED" => on_from(2026, 11),
        "DEFERRED" => on_from(2027, 11),
        _ => false,
    };
    if pq {
        (PqcStatus::Hybrid, label)
    } else {
        (PqcStatus::ClassicalSecure, label)
    }
}

/// `projects/<p>/(global|regions/<r>)/<collection>/<name>` part of a Compute
/// URL, so `www.googleapis.com` and `compute.googleapis.com` links compare equal.
fn gcp_resource_path(url: &str) -> &str {
    url.find("projects/").map(|i| &url[i..]).unwrap_or(url)
}

/// `global` or the region of a Compute resource URL.
fn gcp_scope(url: &str) -> &str {
    url.split("/regions/")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or("global")
}

/// Rows for SSL policies and the target HTTPS / SSL proxies that use them. A
/// proxy without an `sslPolicy` gets Google's default policy (COMPATIBLE,
/// TLS 1.0 floor, post-quantum DEFAULT).
fn gcp_lb_rows(
    policies: &[serde_json::Value],
    https_proxies: &[serde_json::Value],
    ssl_proxies: &[serde_json::Value],
    project: &str,
    c: &ConnectorConfig,
    today: chrono::NaiveDate,
) -> Vec<AssetRow> {
    struct Classified {
        name: String,
        profile: String,
        min_tls: String,
        pq: String,
        status: PqcStatus,
        floor: &'static str,
    }
    let classify = |p: &serde_json::Value| -> Classified {
        let profile = p["profile"].as_str().unwrap_or("COMPATIBLE");
        let min_tls = p["minTlsVersion"].as_str().unwrap_or("TLS_1_0");
        let features: Vec<&str> = p["customFeatures"]
            .as_array()
            .map(|a| a.iter().filter_map(|f| f.as_str()).collect())
            .unwrap_or_default();
        let pq = p["postQuantumKeyExchange"].as_str();
        let (status, floor) = gcp_ssl_policy_pqc(profile, min_tls, &features, pq, today);
        Classified {
            name: p["name"].as_str().unwrap_or("policy").to_string(),
            profile: profile.into(),
            min_tls: min_tls.into(),
            pq: pq.unwrap_or("DEFAULT").into(),
            status,
            floor,
        }
    };
    let google_default = classify(&serde_json::json!({
        "name": "google-default",
        "profile": "COMPATIBLE",
        "minTlsVersion": "TLS_1_0",
    }));
    let policy_tags = |tags: &mut Vec<String>, k: &Classified| {
        tags.push(format!("profile:{}", k.profile));
        tags.push(format!("min-tls:{}", k.min_tls));
        tags.push(format!("pq-kex-mode:{}", k.pq));
        if k.status == PqcStatus::Hybrid {
            tags.push("pq-kex:X25519MLKEM768".into());
        }
    };

    let mut out = Vec::new();
    let mut by_link: Vec<(String, Classified)> = Vec::new();
    for p in policies {
        let link = p["selfLink"].as_str().unwrap_or_default().to_string();
        by_link.push((gcp_resource_path(&link).to_string(), classify(p)));
    }
    let attached = |path: &str| {
        https_proxies
            .iter()
            .chain(ssl_proxies)
            .filter(|x| {
                x["sslPolicy"]
                    .as_str()
                    .is_some_and(|l| gcp_resource_path(l) == path)
            })
            .count()
    };
    for (path, k) in &by_link {
        let scope = gcp_scope(path);
        let mut tags = c.tags.clone();
        policy_tags(&mut tags, k);
        tags.push(format!("scope:{scope}"));
        tags.push(format!("attached-proxies:{}", attached(path)));
        out.push(AssetRow {
            id: format!("gcp-sslpolicy-{project}-{scope}-{}", k.name),
            kind: "ssl_policy".into(),
            address: if path.is_empty() {
                format!("projects/{project}/sslPolicies/{}", k.name)
            } else {
                path.clone()
            },
            environment: c.environment.clone(),
            tags,
            pqc_status: k.status.to_string(),
            tls_version: Some(k.floor.to_string()),
            last_scanned: Some(chrono::Utc::now()),
            source: "gcp".into(),
        });
    }

    let proxies = https_proxies
        .iter()
        .map(|p| ("https", p))
        .chain(ssl_proxies.iter().map(|p| ("ssl", p)));
    for (kind, p) in proxies {
        let name = p["name"].as_str().unwrap_or("proxy");
        let link = p["selfLink"].as_str().unwrap_or_default();
        let scope = gcp_scope(link);
        let mut tags = c.tags.clone();
        tags.push(format!("proxy-type:{kind}"));
        tags.push(format!("scope:{scope}"));
        let (status, floor) = match p["sslPolicy"].as_str().filter(|s| !s.is_empty()) {
            None => {
                tags.push("ssl-policy:google-default".into());
                policy_tags(&mut tags, &google_default);
                (google_default.status, Some(google_default.floor))
            }
            Some(l) => match by_link
                .iter()
                .find(|(path, _)| path == gcp_resource_path(l))
            {
                Some((_, k)) => {
                    tags.push(format!("ssl-policy:{}", k.name));
                    policy_tags(&mut tags, k);
                    (k.status, Some(k.floor))
                }
                None => {
                    // Referenced policy not readable (permissions / partial list).
                    let n = l.rsplit('/').next().unwrap_or(l);
                    tags.push(format!("ssl-policy:{n}"));
                    (PqcStatus::Unknown, None)
                }
            },
        };
        for cert in p["sslCertificates"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
            .iter()
            .filter_map(|x| x.as_str())
            .take(10)
        {
            tags.push(format!("cert:{}", cert.rsplit('/').next().unwrap_or(cert)));
        }
        if let Some(m) = p["certificateMap"].as_str().filter(|s| !s.is_empty()) {
            tags.push(format!(
                "certificate-map:{}",
                m.rsplit('/').next().unwrap_or(m)
            ));
        }
        out.push(AssetRow {
            id: format!("gcp-lb-{project}-{scope}-{name}"),
            kind: "load_balancer_proxy".into(),
            address: if link.is_empty() {
                format!("projects/{project}/{kind}Proxies/{name}")
            } else {
                gcp_resource_path(link).to_string()
            },
            environment: c.environment.clone(),
            tags,
            pqc_status: status.to_string(),
            tls_version: floor.map(str::to_string),
            last_scanned: Some(chrono::Utc::now()),
            source: "gcp".into(),
        });
    }
    out
}

/// Signed AWS JSON POST to `service`.`target`; returns the parsed response.
async fn aws_post(
    client: &reqwest::Client,
    creds: &AwsCredentials,
    region: &str,
    service: &str,
    target: &str,
    body: &str,
) -> Option<serde_json::Value> {
    let host = format!("{service}.{region}.amazonaws.com");
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth = sigv4_authorization(
        &creds.access_key,
        &creds.secret_key,
        creds.token(),
        region,
        service,
        &host,
        target,
        &amz_date,
        body,
    );
    let resp = with_token(client.post(format!("https://{host}/")), creds)
        .header("Content-Type", "application/x-amz-json-1.1")
        .header("X-Amz-Target", target)
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", auth)
        .body(body.to_string())
        .send()
        .await
        .ok()?;
    resp.json::<serde_json::Value>().await.ok()
}

/// AWS: enumerate KMS keys (enriched via DescribeKey key specs), ACM
/// certificates, Private CAs, ELBv2 TLS listeners and CloudFront
/// distributions, classifying each by quantum exposure.
///
/// IAM (read-only): `kms:ListKeys`, `kms:DescribeKey`, `acm:ListCertificates`,
/// `acm:DescribeCertificate`, `acm-pca:ListCertificateAuthorities`,
/// `elasticloadbalancing:DescribeLoadBalancers`,
/// `elasticloadbalancing:DescribeListeners`, `cloudfront:ListDistributions`.
/// Each sub-API is independent: a denied or failing call yields no rows for
/// that service only.
async fn discover_aws(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let Some(creds) = AwsCredentials::from_env() else {
        tracing::warn!(connector = %c.name, "AWS credentials not set (AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY, plus AWS_SESSION_TOKEN for temporary credentials); skipping");
        return Vec::new();
    };
    let region = c
        .tags
        .iter()
        .find_map(|t| t.strip_prefix("region:"))
        .unwrap_or("us-east-1")
        .to_string();
    let mut out = Vec::new();

    // --- KMS keys, enriched with DescribeKey key specs ---
    if let Some(json) = aws_post(
        client,
        &creds,
        &region,
        "kms",
        "TrentService.ListKeys",
        "{}",
    )
    .await
    {
        for k in json["Keys"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(200)
        {
            let id = k["KeyId"].as_str().unwrap_or_default().to_string();
            if id.is_empty() {
                continue;
            }
            let (spec, usage, arn) = match aws_post(
                client,
                &creds,
                &region,
                "kms",
                "TrentService.DescribeKey",
                &format!("{{\"KeyId\":\"{id}\"}}"),
            )
            .await
            {
                Some(d) => {
                    let m = &d["KeyMetadata"];
                    (
                        m["KeySpec"]
                            .as_str()
                            .or(m["CustomerMasterKeySpec"].as_str())
                            .unwrap_or("UNKNOWN")
                            .to_string(),
                        m["KeyUsage"].as_str().unwrap_or("").to_string(),
                        m["Arn"].as_str().map(str::to_string),
                    )
                }
                None => ("UNKNOWN".to_string(), String::new(), None),
            };
            out.push(AssetRow {
                id: format!("aws-kms-{id}"),
                kind: "kms_key".into(),
                // DescribeKey's ARN carries the account; ListKeys' KeyArn
                // is the fallback when DescribeKey is denied.
                address: arn
                    .or_else(|| k["KeyArn"].as_str().map(str::to_string))
                    .unwrap_or_else(|| format!("arn:aws:kms:{region}::key/{id}")),
                environment: c.environment.clone(),
                tags: {
                    let mut t = c.tags.clone();
                    t.push(format!("spec:{spec}"));
                    if !usage.is_empty() {
                        t.push(format!("usage:{usage}"));
                    }
                    t
                },
                pqc_status: key_spec_to_pqc(&spec).to_string(),
                tls_version: None,
                last_scanned: Some(chrono::Utc::now()),
                source: "aws".into(),
            });
        }
    }

    // --- ACM certificates, enriched with DescribeCertificate key algorithms ---
    if let Some(json) = aws_post(
        client,
        &creds,
        &region,
        "acm",
        "CertificateManager.ListCertificates",
        "{}",
    )
    .await
    {
        for cert in json["CertificateSummaryList"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(200)
        {
            let arn = cert["CertificateArn"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let domain = cert["DomainName"].as_str().unwrap_or("cert").to_string();
            if arn.is_empty() {
                continue;
            }
            let algo = match aws_post(
                client,
                &creds,
                &region,
                "acm",
                "CertificateManager.DescribeCertificate",
                &format!("{{\"CertificateArn\":\"{arn}\"}}"),
            )
            .await
            {
                Some(d) => d["Certificate"]["KeyAlgorithm"]
                    .as_str()
                    .unwrap_or("UNKNOWN")
                    .to_string(),
                None => cert["KeyAlgorithm"]
                    .as_str()
                    .unwrap_or("UNKNOWN")
                    .to_string(),
            };
            out.push(AssetRow {
                id: format!("aws-acm-{domain}"),
                kind: "certificate".into(),
                address: arn,
                environment: c.environment.clone(),
                tags: {
                    let mut t = c.tags.clone();
                    t.push(format!("algo:{algo}"));
                    t
                },
                pqc_status: key_spec_to_pqc(&algo).to_string(),
                tls_version: None,
                last_scanned: Some(chrono::Utc::now()),
                source: "aws".into(),
            });
        }
    }

    // --- ACM Private CA (ACM-PCA): the CA key algorithms are high blast-radius ---
    if let Some(json) = aws_post(
        client,
        &creds,
        &region,
        "acm-pca",
        "ACMPrivateCA.ListCertificateAuthorities",
        "{}",
    )
    .await
    {
        for ca in json["CertificateAuthorities"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .take(100)
        {
            let arn = ca["Arn"].as_str().unwrap_or_default().to_string();
            if arn.is_empty() {
                continue;
            }
            let algo = ca["CertificateAuthorityConfiguration"]["KeyAlgorithm"]
                .as_str()
                .unwrap_or("UNKNOWN")
                .to_string();
            let name = arn.rsplit('/').next().unwrap_or("ca").to_string();
            out.push(AssetRow {
                id: format!("aws-pca-{name}"),
                kind: "private_ca".into(),
                address: arn,
                environment: c.environment.clone(),
                tags: {
                    let mut t = c.tags.clone();
                    t.push(format!("algo:{algo}"));
                    t.push("ca".into());
                    t
                },
                pqc_status: key_spec_to_pqc(&algo).to_string(),
                tls_version: None,
                last_scanned: Some(chrono::Utc::now()),
                source: "aws".into(),
            });
        }
    }

    // --- ELBv2 (ALB / NLB) TLS listeners: where cloud traffic is decrypted ---
    out.extend(discover_aws_elbv2(client, &creds, &region, c).await);

    // --- CloudFront distributions (global): viewer security policy + origins ---
    out.extend(discover_aws_cloudfront(client, &creds, c).await);

    tracing::info!(connector = %c.name, discovered = out.len(), "AWS KMS/ACM/PCA/ELB/CloudFront connector");
    out
}

async fn aws_query(
    client: &reqwest::Client,
    creds: &AwsCredentials,
    region: &str,
    service: &str,
    body: &str,
) -> Option<String> {
    let host = format!("{service}.{region}.amazonaws.com");
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth = sigv4_query_authorization(
        &creds.access_key,
        &creds.secret_key,
        creds.token(),
        region,
        service,
        &host,
        &amz_date,
        body,
    );
    let resp = with_token(client.post(format!("https://{host}/")), creds)
        .header(
            "Content-Type",
            "application/x-www-form-urlencoded; charset=utf-8",
        )
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", auth)
        .body(body.to_string())
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        tracing::warn!(service, status = %resp.status(), "AWS query API call failed");
        return None;
    }
    resp.text().await.ok()
}

/// Text of the first `<tag>...</tag>` in `xml`.
fn xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)? + s;
    Some(xml[s..e].trim())
}

/// The top-level `<member>` elements directly inside `<list>` (nested
/// `<member>` lists such as Certificates / DefaultActions stay inside their
/// parent).
fn xml_members<'a>(xml: &'a str, list: &str) -> Vec<&'a str> {
    match xml_text(xml, list) {
        Some(body) => xml_elements(body, "member"),
        None => Vec::new(),
    }
}

/// Bodies of the outermost `<tag>...</tag>` elements in `xml` (a same-named
/// element nested inside one stays part of its parent's body).
fn xml_elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let (mut depth, mut start, mut i) = (0usize, 0usize, 0usize);
    while i < xml.len() {
        if xml[i..].starts_with(&open) {
            if depth == 0 {
                start = i + open.len();
            }
            depth += 1;
            i += open.len();
        } else if xml[i..].starts_with(&close) {
            if depth == 1 {
                out.push(&xml[start..i]);
            }
            depth = depth.saturating_sub(1);
            i += close.len();
        } else {
            i += xml[i..].chars().next().map(char::len_utf8).unwrap_or(1);
        }
    }
    out
}

/// `xml` with every `<tag>...</tag>` subtree of the given tags removed, so
/// `xml_text` on the remainder only sees the element's *own* fields (e.g. a
/// CloudFront distribution's `<DomainName>` rather than its first origin's).
fn xml_without(xml: &str, tags: &[&str]) -> String {
    let mut s = xml.to_string();
    for tag in tags {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        while let Some(a) = s.find(&open) {
            let Some(rel) = s[a..].find(&close) else {
                break;
            };
            s.replace_range(a..a + rel + close.len(), "");
        }
    }
    s
}

/// Classify an ELBv2 TLS security policy by quantum exposure. AWS's "PQ"
/// policies negotiate a hybrid ML-KEM key exchange; legacy policies that still
/// allow TLS 1.0 / 1.1 are weak today.
pub fn elb_policy_pqc(policy: &str) -> (PqcStatus, &'static str) {
    let p = policy.to_ascii_uppercase();
    if p.contains("-PQ-") || p.ends_with("-PQ") {
        (PqcStatus::Hybrid, "TLS1.3")
    } else if p.contains("TLS13-1-3") {
        (PqcStatus::ClassicalSecure, "TLS1.3")
    } else if p.contains("TLS13-1-2") || p.contains("TLS-1-2") || p.contains("FS-1-2") {
        (PqcStatus::ClassicalSecure, "TLS1.2")
    } else {
        // 2016-08 (the long-time default), 2015-*, TLS-1-1, TLS13-1-0/1-1, FS-2018-06 ...
        (PqcStatus::ClassicalWeak, "TLS1.0")
    }
}

/// ALB / NLB listeners terminating TLS, with their security policy.
async fn discover_aws_elbv2(
    client: &reqwest::Client,
    creds: &AwsCredentials,
    region: &str,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let mut out = Vec::new();
    let mut marker: Option<String> = None;
    let mut lbs: Vec<(String, String)> = Vec::new(); // (arn, name)
    for _ in 0..20 {
        let mut body = "Action=DescribeLoadBalancers&Version=2015-12-01&PageSize=400".to_string();
        if let Some(m) = &marker {
            body.push_str(&format!("&Marker={}", urlencode(m)));
        }
        let Some(xml) = aws_query(client, creds, region, "elasticloadbalancing", &body).await
        else {
            break;
        };
        for lb in xml_members(&xml, "LoadBalancers") {
            if let (Some(arn), Some(name)) = (
                xml_text(lb, "LoadBalancerArn"),
                xml_text(lb, "LoadBalancerName"),
            ) {
                lbs.push((arn.to_string(), name.to_string()));
            }
        }
        marker = xml_text(&xml, "NextMarker")
            .filter(|m| !m.is_empty())
            .map(str::to_string);
        if marker.is_none() {
            break;
        }
    }
    for (lb_arn, lb_name) in lbs.into_iter().take(500) {
        let body = format!(
            "Action=DescribeListeners&Version=2015-12-01&LoadBalancerArn={}",
            urlencode(&lb_arn)
        );
        let Some(xml) = aws_query(client, creds, region, "elasticloadbalancing", &body).await
        else {
            continue;
        };
        out.extend(elb_listener_rows(&xml, &lb_name, c));
    }
    out
}

fn elb_listener_rows(xml: &str, lb_name: &str, c: &ConnectorConfig) -> Vec<AssetRow> {
    let mut out = Vec::new();
    for l in xml_members(xml, "Listeners") {
        let proto = xml_text(l, "Protocol").unwrap_or_default();
        if !matches!(proto, "HTTPS" | "TLS") {
            continue;
        }
        let Some(arn) = xml_text(l, "ListenerArn") else {
            continue;
        };
        let port = xml_text(l, "Port").unwrap_or("?");
        let policy = xml_text(l, "SslPolicy").unwrap_or("UNKNOWN");
        let (pqc, min_tls) = elb_policy_pqc(policy);
        out.push(AssetRow {
            id: format!("aws-elb-{lb_name}-{port}"),
            kind: "load_balancer_listener".into(),
            address: arn.to_string(),
            environment: c.environment.clone(),
            tags: {
                let mut t = c.tags.clone();
                t.push(format!("policy:{policy}"));
                t.push(format!("protocol:{proto}"));
                t.push(format!("port:{port}"));
                t.push(format!("lb:{lb_name}"));
                t
            },
            pqc_status: pqc.to_string(),
            tls_version: Some(min_tls.to_string()),
            last_scanned: Some(chrono::Utc::now()),
            source: "aws".into(),
        });
    }
    out
}

// ---- AWS CloudFront: viewer TLS security policy + origin TLS -----------------

/// Signed GET against an AWS REST/XML API; returns the response body.
#[allow(clippy::too_many_arguments)]
async fn aws_rest_get(
    client: &reqwest::Client,
    creds: &AwsCredentials,
    region: &str,
    service: &str,
    host: &str,
    path: &str,
    params: &[(&str, &str)],
) -> Option<String> {
    let amz_date = chrono::Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
    let auth = sigv4_get_authorization(
        &creds.access_key,
        &creds.secret_key,
        creds.token(),
        region,
        service,
        host,
        path,
        params,
        &amz_date,
    );
    let query = canonical_query(params);
    let url = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    let resp = with_token(client.get(url), creds)
        .header("X-Amz-Date", &amz_date)
        .header("Authorization", auth)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        tracing::warn!(service, status = %resp.status(), "AWS REST API call failed");
        return None;
    }
    resp.text().await.ok()
}

/// Classify a CloudFront *viewer* security policy (`MinimumProtocolVersion`).
///
/// AWS added hybrid post-quantum key establishment to **all** existing
/// CloudFront viewer security policies on 2025-09-05, enabled by default for
/// client-to-edge connections, and introduced the TLS 1.3-only `TLSv1.3_2025`
/// policy. The supported quantum-safe groups are `X25519MLKEM768` and
/// `SecP256r1MLKEM768`, and only over TLS 1.3 (TLS 1.2 and earlier stay
/// classical):
///   <https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/secure-connections-supported-viewer-protocols-ciphers.html>
///   <https://aws.amazon.com/about-aws/whats-new/2025/09/amazon-cloudfront-TLS-policy-post-quantum-support/>
///
/// Every policy therefore offers the hybrid group to TLS 1.3 clients. As for
/// ELBv2 (`elb_policy_pqc`), a policy that still accepts TLS 1.0 / 1.1 / SSLv3
/// is classified by that legacy floor (`ClassicalWeak`); `TLSv1.2_*` policies
/// are `Hybrid` with a classical TLS 1.2 fallback (tagged by the caller).
/// Unrecognised policy names are `Unknown`, never assumed PQ.
///
/// With the default `*.cloudfront.net` certificate CloudFront "automatically
/// sets the security policy to TLSv1 regardless of the value that you set"
/// (API_ViewerCertificate), so `default_cert` forces `TLSv1`.
pub fn cloudfront_policy_pqc(
    min_protocol: &str,
    default_cert: bool,
) -> (PqcStatus, Option<&'static str>) {
    let policy = if default_cert { "TLSv1" } else { min_protocol };
    match policy {
        "TLSv1.3_2025" => (PqcStatus::Hybrid, Some("TLS1.3")),
        "TLSv1.2_2018" | "TLSv1.2_2019" | "TLSv1.2_2021" | "TLSv1.2_2025" => {
            (PqcStatus::Hybrid, Some("TLS1.2"))
        }
        "TLSv1.1_2016" => (PqcStatus::ClassicalWeak, Some("TLS1.1")),
        "TLSv1_2016" | "TLSv1" => (PqcStatus::ClassicalWeak, Some("TLS1.0")),
        "SSLv3" => (PqcStatus::ClassicalWeak, Some("SSLv3")),
        _ => (PqcStatus::Unknown, None),
    }
}

/// Classify the CloudFront -> custom-origin TLS leg. AWS documents hybrid PQ
/// only for viewer (client-to-edge) connections, so the origin leg is at best
/// `ClassicalSecure`. `http-only` (or `match-viewer` while viewers may use
/// plain HTTP) sends traffic to the origin unencrypted.
pub fn cloudfront_origin_pqc(
    protocol_policy: &str,
    ssl_protocols: &[&str],
    viewer_allows_http: bool,
) -> (PqcStatus, Option<&'static str>) {
    if protocol_policy == "http-only" || (protocol_policy == "match-viewer" && viewer_allows_http) {
        return (PqcStatus::ClassicalWeak, None);
    }
    if ssl_protocols.contains(&"SSLv3") {
        (PqcStatus::ClassicalWeak, Some("SSLv3"))
    } else if ssl_protocols.contains(&"TLSv1") {
        (PqcStatus::ClassicalWeak, Some("TLS1.0"))
    } else if ssl_protocols.contains(&"TLSv1.1") {
        (PqcStatus::ClassicalWeak, Some("TLS1.1"))
    } else if ssl_protocols.contains(&"TLSv1.2") {
        (PqcStatus::ClassicalSecure, Some("TLS1.2"))
    } else {
        (PqcStatus::Unknown, None)
    }
}

/// CloudFront distributions (global service: endpoint `cloudfront.amazonaws.com`,
/// signed for `us-east-1` / service `cloudfront`).
///
/// IAM: `cloudfront:ListDistributions`. The ACM key-algorithm enrichment of
/// viewer certificates reuses `acm:DescribeCertificate` (us-east-1, where
/// CloudFront certificates must live); without it the rows are still emitted.
async fn discover_aws_cloudfront(
    client: &reqwest::Client,
    creds: &AwsCredentials,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let mut out = Vec::new();
    let mut marker: Option<String> = None;
    for _ in 0..50 {
        let mut params: Vec<(&str, &str)> = vec![("MaxItems", "100")];
        if let Some(m) = &marker {
            params.push(("Marker", m.as_str()));
        }
        let Some(xml) = aws_rest_get(
            client,
            creds,
            "us-east-1",
            "cloudfront",
            "cloudfront.amazonaws.com",
            "/2020-05-31/distribution",
            &params,
        )
        .await
        else {
            break;
        };
        out.extend(cloudfront_rows(&xml, c));
        marker = cloudfront_next_marker(&xml);
        if marker.is_none() {
            break;
        }
    }

    // Enrich ACM-backed viewer certificates with their key algorithm.
    let mut algos: std::collections::HashMap<String, String> = Default::default();
    for row in out.iter_mut().filter(|r| r.kind == "cdn_distribution") {
        let Some(arn) = row
            .tags
            .iter()
            .find_map(|t| t.strip_prefix("cert:arn:aws:acm:"))
            .map(|rest| format!("arn:aws:acm:{rest}"))
        else {
            continue;
        };
        if !algos.contains_key(&arn) && algos.len() < 100 {
            let algo = aws_post(
                client,
                creds,
                "us-east-1",
                "acm",
                "CertificateManager.DescribeCertificate",
                &serde_json::json!({ "CertificateArn": arn }).to_string(),
            )
            .await
            .and_then(|d| d["Certificate"]["KeyAlgorithm"].as_str().map(String::from))
            .unwrap_or_default();
            algos.insert(arn.clone(), algo);
        }
        if let Some(algo) = algos.get(&arn).filter(|a| !a.is_empty()) {
            row.tags.push(format!("cert-algo:{algo}"));
        }
    }
    out
}

/// `NextMarker` when a `ListDistributions` page is truncated.
fn cloudfront_next_marker(xml: &str) -> Option<String> {
    // Both elements only occur at the DistributionList level.
    if xml_text(xml, "IsTruncated") != Some("true") {
        return None;
    }
    xml_text(xml, "NextMarker")
        .filter(|m| !m.is_empty())
        .map(str::to_string)
}

/// One row per distribution (viewer TLS) plus one per custom origin (origin TLS)
/// from a `ListDistributions` XML page.
fn cloudfront_rows(xml: &str, c: &ConnectorConfig) -> Vec<AssetRow> {
    let mut out = Vec::new();
    for d in xml_elements(xml, "DistributionSummary") {
        // Strip nested collections so Id / DomainName / Enabled are the
        // distribution's own fields.
        let own = xml_without(
            d,
            &[
                "Origins",
                "OriginGroups",
                "DefaultCacheBehavior",
                "CacheBehaviors",
                "CustomErrorResponses",
                "ConnectionFunctionAssociation",
                "AliasICPRecordals",
                "Restrictions",
                "ViewerMtlsConfig",
            ],
        );
        let Some(id) = xml_text(&own, "Id").filter(|s| !s.is_empty()) else {
            continue;
        };
        let arn = xml_text(&own, "ARN")
            .map(str::to_string)
            .unwrap_or_else(|| format!("cloudfront:{id}"));
        let domain = xml_text(&own, "DomainName").unwrap_or_default();
        let vc = xml_text(&own, "ViewerCertificate").unwrap_or_default();
        let default_cert = xml_text(vc, "CloudFrontDefaultCertificate") == Some("true");
        let configured = xml_text(vc, "MinimumProtocolVersion").unwrap_or("UNKNOWN");
        let (pqc, min_tls) = cloudfront_policy_pqc(configured, default_cert);
        let viewer_policy = xml_text(d, "DefaultCacheBehavior")
            .and_then(|b| xml_text(b, "ViewerProtocolPolicy"))
            .unwrap_or("UNKNOWN");
        // Any cache behavior that still serves plain HTTP to viewers.
        let viewer_allows_http = viewer_policy == "allow-all"
            || xml_text(d, "CacheBehaviors")
                .map(|b| {
                    xml_elements(b, "ViewerProtocolPolicy")
                        .iter()
                        .any(|p| p.trim() == "allow-all")
                })
                .unwrap_or(false);

        let mut tags = c.tags.clone();
        tags.push(format!(
            "policy:{}",
            if default_cert { "TLSv1" } else { configured }
        ));
        if default_cert {
            tags.push("cert-source:cloudfront-default".into());
            tags.push(format!("configured-policy:{configured}"));
        } else if let Some(acm) = xml_text(vc, "ACMCertificateArn").filter(|s| !s.is_empty()) {
            tags.push("cert-source:acm".into());
            tags.push(format!("cert:{acm}"));
        } else if let Some(iam) = xml_text(vc, "IAMCertificateId").filter(|s| !s.is_empty()) {
            tags.push("cert-source:iam".into());
            tags.push(format!("cert:{iam}"));
        }
        if let Some(m) = xml_text(vc, "SSLSupportMethod").filter(|s| !s.is_empty()) {
            tags.push(format!("ssl-support:{m}"));
        }
        if pqc == PqcStatus::Hybrid {
            tags.push("pq-kex:X25519MLKEM768".into());
            if min_tls == Some("TLS1.2") {
                tags.push("classical-fallback:TLS1.2".into());
            }
        }
        tags.push(format!("viewer-protocol:{viewer_policy}"));
        if viewer_allows_http {
            tags.push("viewer-http:allowed".into());
        }
        if !domain.is_empty() {
            tags.push(format!("domain:{domain}"));
        }
        if let Some(aliases) = xml_text(&own, "Aliases") {
            for a in xml_elements(aliases, "CNAME").into_iter().take(10) {
                tags.push(format!("alias:{}", a.trim()));
            }
        }
        if xml_text(&own, "Enabled") == Some("false") {
            tags.push("disabled".into());
        }
        out.push(AssetRow {
            id: format!("aws-cloudfront-{id}"),
            kind: "cdn_distribution".into(),
            address: arn.clone(),
            environment: c.environment.clone(),
            tags,
            pqc_status: pqc.to_string(),
            tls_version: min_tls.map(str::to_string),
            last_scanned: Some(chrono::Utc::now()),
            source: "aws".into(),
        });

        // Custom origins: CloudFront -> origin TLS leg.
        let origins = xml_text(d, "Origins")
            .map(|o| xml_elements(o, "Origin"))
            .unwrap_or_default();
        for o in origins {
            let Some(coc) = xml_text(o, "CustomOriginConfig") else {
                continue; // S3 / VPC origins: AWS-managed transport
            };
            let own_o = xml_without(o, &["CustomOriginConfig", "CustomHeaders", "OriginShield"]);
            let origin_id = xml_text(&own_o, "Id").unwrap_or("origin");
            let origin_domain = xml_text(&own_o, "DomainName").unwrap_or_default();
            let proto_policy = xml_text(coc, "OriginProtocolPolicy").unwrap_or("UNKNOWN");
            let protocols: Vec<&str> = xml_text(coc, "OriginSslProtocols")
                .map(|p| xml_elements(p, "SslProtocol"))
                .unwrap_or_default()
                .into_iter()
                .map(str::trim)
                .collect();
            let (opqc, otls) = cloudfront_origin_pqc(proto_policy, &protocols, viewer_allows_http);
            let mut otags = c.tags.clone();
            otags.push(format!("origin-protocol:{proto_policy}"));
            if !protocols.is_empty() {
                otags.push(format!("origin-ssl-protocols:{}", protocols.join(",")));
            }
            if otls.is_none() && opqc == PqcStatus::ClassicalWeak {
                otags.push("plaintext".into());
            }
            otags.push(format!("distribution:{id}"));
            out.push(AssetRow {
                id: format!("aws-cloudfront-{id}-origin-{origin_id}"),
                kind: "cdn_origin".into(),
                address: if origin_domain.is_empty() {
                    format!("{arn}/origin/{origin_id}")
                } else {
                    origin_domain.to_string()
                },
                environment: c.environment.clone(),
                tags: otags,
                pqc_status: opqc.to_string(),
                tls_version: otls.map(str::to_string),
                last_scanned: Some(chrono::Utc::now()),
                source: "aws".into(),
            });
        }
    }
    out
}

fn urlencode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// OAuth2 client-credentials token for one Azure resource `scope`.
async fn azure_token(
    client: &reqwest::Client,
    tenant: &str,
    cid: &str,
    secret: &str,
    scope: &str,
) -> Option<String> {
    let r = client
        .post(format!(
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
        ))
        .form(&[
            ("grant_type", "client_credentials"),
            ("client_id", cid),
            ("client_secret", secret),
            ("scope", scope),
        ])
        .send()
        .await
        .ok()?;
    r.json::<serde_json::Value>()
        .await
        .ok()
        .and_then(|j| j["access_token"].as_str().map(String::from))
}

/// Azure: Key Vault keys (vault URL in `endpoints[0]`) and Application Gateway
/// TLS listeners (subscription from a `subscription:<id>` tag or
/// `AZURE_SUBSCRIPTION_ID`). Each part is independent: one failing (token,
/// RBAC, network) never suppresses the other.
async fn discover_azure(client: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let (Ok(tenant), Ok(cid), Ok(secret)) = (
        std::env::var("AZURE_TENANT_ID"),
        std::env::var("AZURE_CLIENT_ID"),
        std::env::var("AZURE_CLIENT_SECRET"),
    ) else {
        tracing::warn!(connector = %c.name, "Azure credentials not set; skipping");
        return Vec::new();
    };
    let subscription = c
        .tags
        .iter()
        .find_map(|t| t.strip_prefix("subscription:"))
        .map(str::to_string)
        .or_else(|| std::env::var("AZURE_SUBSCRIPTION_ID").ok())
        .filter(|s| !s.trim().is_empty());
    let vault = c.endpoints.first().cloned();
    if vault.is_none() && subscription.is_none() {
        tracing::warn!(
            connector = %c.name,
            "Azure connector needs the vault URL in endpoints[0] and/or a subscription \
             (tag subscription:<id> or AZURE_SUBSCRIPTION_ID)"
        );
        return Vec::new();
    }

    let mut out = Vec::new();
    if let Some(vault) = vault {
        out.extend(discover_azure_key_vault(client, &tenant, &cid, &secret, &vault, c).await);
    }
    if let Some(sub) = subscription {
        out.extend(discover_azure_appgw(client, &tenant, &cid, &secret, &sub, c).await);
    }
    tracing::info!(connector = %c.name, discovered = out.len(), "Azure Key Vault/Application Gateway connector");
    out
}

/// Key Vault keys and certificates.
///
/// Each key is read individually for its type, RSA modulus size or curve
/// (the list call returns only identifiers); keys that back a certificate are
/// tagged `managed:certificate`. Each certificate's public part (`cer`) is
/// classified like an Application Gateway certificate. Paging (`nextLink`) is
/// followed within the vault.
///
/// RBAC: `Microsoft.KeyVault/vaults/keys/read` and
/// `Microsoft.KeyVault/vaults/certificates/read` data actions ("Key Vault
/// Reader" plus "Key Vault Certificate User"), or `list` / `get` access
/// policies on keys and certificates. Key material and secrets are never read.
async fn discover_azure_key_vault(
    client: &reqwest::Client,
    tenant: &str,
    cid: &str,
    secret: &str,
    vault: &str,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let Some(token) = azure_token(
        client,
        tenant,
        cid,
        secret,
        "https://vault.azure.net/.default",
    )
    .await
    else {
        tracing::warn!(connector = %c.name, "Azure Key Vault token acquisition failed");
        return Vec::new();
    };
    let vault = vault.trim_end_matches('/');
    let mut out = Vec::new();

    for item in keyvault_list(client, &token, vault, "keys").await {
        let Some(kid) = item["kid"].as_str() else {
            continue;
        };
        let detail = keyvault_get(client, &token, vault, kid).await;
        out.push(azure_key_row(kid, &item, detail.as_ref(), c));
    }
    for item in keyvault_list(client, &token, vault, "certificates").await {
        let Some(id) = item["id"].as_str() else {
            continue;
        };
        let detail = keyvault_get(client, &token, vault, id).await;
        out.extend(azure_certificate_rows(id, detail.as_ref(), c));
    }
    out
}

/// Every item of a Key Vault collection (`keys`, `certificates`), following
/// `nextLink` only within the same vault (at most 50 pages).
async fn keyvault_list(
    client: &reqwest::Client,
    token: &str,
    vault: &str,
    collection: &str,
) -> Vec<serde_json::Value> {
    let mut items = Vec::new();
    let mut url = Some(format!("{vault}/{collection}?api-version=7.4"));
    for _ in 0..50 {
        let Some(u) = url.take() else { break };
        let Ok(r) = client
            .get(&u)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
        else {
            break;
        };
        if !r.status().is_success() {
            tracing::warn!(
                vault,
                collection,
                status = r.status().as_u16(),
                "Key Vault list failed"
            );
            break;
        }
        let Ok(json) = r.json::<serde_json::Value>().await else {
            break;
        };
        items.extend(json["value"].as_array().cloned().unwrap_or_default());
        url = json["nextLink"]
            .as_str()
            .filter(|n| keyvault_same_vault(vault, n))
            .map(str::to_string);
    }
    items
}

/// Whether `url` points into `vault` (scheme and host), so a page link
/// cannot send the bearer token elsewhere.
pub(crate) fn keyvault_same_vault(vault: &str, url: &str) -> bool {
    let v = vault.trim_end_matches('/').to_ascii_lowercase();
    let u = url.to_ascii_lowercase();
    u.strip_prefix(&v).is_some_and(|rest| rest.starts_with('/'))
}

/// One Key Vault object (a key or certificate), or `None` if it cannot be read.
async fn keyvault_get(
    client: &reqwest::Client,
    token: &str,
    vault: &str,
    id: &str,
) -> Option<serde_json::Value> {
    if !keyvault_same_vault(vault, id) {
        return None;
    }
    let r = client
        .get(format!("{id}?api-version=7.4"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .ok()?;
    if !r.status().is_success() {
        return None;
    }
    r.json().await.ok()
}

/// Bits in a big-endian unsigned integer given as unpadded base64url (a JWK
/// `n`).
fn b64url_uint_bits(s: &str) -> Option<u32> {
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('=').as_bytes())
        .ok()?;
    let first = bytes.iter().position(|b| *b != 0)?;
    let len = u32::try_from(bytes.len() - first).ok()?;
    Some(len * 8 - bytes[first].leading_zeros())
}

/// A Key Vault key row from its list item and, when readable, its JWK.
pub(crate) fn azure_key_row(
    kid: &str,
    item: &serde_json::Value,
    detail: Option<&serde_json::Value>,
    c: &ConnectorConfig,
) -> AssetRow {
    let name = kid
        .trim_end_matches('/')
        .split("/keys/")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or("key")
        .to_string();
    let mut tags = c.tags.clone();
    let managed = detail
        .and_then(|d| d["managed"].as_bool())
        .or_else(|| item["managed"].as_bool())
        .unwrap_or(false);
    if managed {
        tags.push("managed:certificate".into());
    }
    let pqc = match detail.map(|d| &d["key"]) {
        Some(k) if k["kty"].is_string() => {
            let kty = k["kty"].as_str().unwrap_or_default();
            let family = kty.trim_end_matches("-HSM").to_ascii_uppercase();
            tags.push(format!("kty:{kty}"));
            if kty.ends_with("-HSM") {
                tags.push("protection:hsm".into());
            }
            let spec = match family.as_str() {
                "RSA" => {
                    let bits = k["n"].as_str().and_then(b64url_uint_bits);
                    if let Some(b) = bits {
                        tags.push(format!("key_bits:{b}"));
                    }
                    format!("RSA_{}", bits.map_or("?".into(), |b| b.to_string()))
                }
                "EC" => {
                    let crv = k["crv"].as_str().unwrap_or("?");
                    tags.push(format!("curve:{crv}"));
                    if let Some(b) = curve_bits(&format!("ECDSA {crv}")) {
                        tags.push(format!("key_bits:{b}"));
                    }
                    format!("EC_{crv}")
                }
                "OCT" => "OCT".to_string(),
                other => other.to_string(),
            };
            tags.push(format!("spec:{spec}"));
            key_spec_to_pqc(&spec)
        }
        _ => {
            tags.push("key-read:unavailable".into());
            PqcStatus::Unknown
        }
    };
    AssetRow {
        id: format!("azure-kv-{name}"),
        kind: "kms_key".into(),
        address: kid.to_string(),
        environment: c.environment.clone(),
        tags,
        pqc_status: pqc.to_string(),
        tls_version: None,
        last_scanned: Some(chrono::Utc::now()),
        source: "azure".into(),
    }
}

/// `certificate` rows for a Key Vault certificate: its public part (`cer`),
/// classified; one row saying why when it cannot be read.
pub(crate) fn azure_certificate_rows(
    id: &str,
    detail: Option<&serde_json::Value>,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let name = id
        .trim_end_matches('/')
        .split("/certificates/")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or("certificate")
        .to_string();
    let mut base = c.tags.clone();
    base.push("cert-source:keyvault".into());
    let certs = detail
        .and_then(|d| d["cer"].as_str())
        .map(appgw_certs_from_b64)
        .unwrap_or_default();
    let row = |suffix: String, address: String, tags: Vec<String>, pqc: PqcStatus| AssetRow {
        id: format!("azure-kv-cert-{name}{suffix}"),
        kind: "certificate".into(),
        address,
        environment: c.environment.clone(),
        tags,
        pqc_status: pqc.to_string(),
        tls_version: None,
        last_scanned: Some(chrono::Utc::now()),
        source: "azure".into(),
    };
    if certs.is_empty() {
        let mut tags = base;
        tags.push("key-algorithm:unavailable".into());
        tags.push(format!(
            "cert-read:{}",
            if detail.is_none() {
                "Key Vault denied or failed the read (needs Microsoft.KeyVault/vaults/certificates/read)"
            } else {
                "no parsable public part (cer)"
            }
        ));
        return vec![row(String::new(), id.to_string(), tags, PqcStatus::Unknown)];
    }
    certs
        .iter()
        .enumerate()
        .map(|(i, cert)| {
            let mut tags = base.clone();
            tags.push(format!("chain:{}", if cert.ca { "ca" } else { "leaf" }));
            tags.push(format!("subject:{}", cert.subject));
            tags.push(format!("algo:{}", cert.signature));
            tags.push(format!("key:{}", cert.key));
            if let Some(b) = cert.key_bits {
                tags.push(format!("key_bits:{b}"));
            }
            if let Some(n) = &cert.not_after {
                tags.push(format!("not_after:{n}"));
            }
            tags.extend(cert.ids.iter().cloned());
            let (suffix, address) = if i == 0 {
                (String::new(), id.to_string())
            } else {
                (format!("-{i}"), format!("{id}#{i}"))
            };
            row(suffix, address, tags, cert.pqc)
        })
        .collect()
}

/// Application Gateways in a subscription, via ARM, with the key algorithm,
/// size / curve, signature algorithm and expiry of every certificate they
/// hold: listener certificates (`sslCertificates`), backend trusted roots
/// (`trustedRootCertificates`) and mTLS client CAs
/// (`trustedClientCertificates`).
///
/// RBAC: `Microsoft.Network/applicationGateways/read` at subscription (or
/// resource-group) scope; the built-in **Reader** role is sufficient. A
/// listener certificate kept in Key Vault (`keyVaultSecretId`) is read from
/// the vault's *certificate* object (its public part only, never the
/// secret), which needs `Microsoft.KeyVault/vaults/certificates/read` on that
/// vault (e.g. "Key Vault Certificate User", or a `get` certificate access
/// policy). Without it the certificate row says so instead of guessing.
async fn discover_azure_appgw(
    client: &reqwest::Client,
    tenant: &str,
    cid: &str,
    secret: &str,
    subscription: &str,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let Some(token) = azure_token(
        client,
        tenant,
        cid,
        secret,
        "https://management.azure.com/.default",
    )
    .await
    else {
        tracing::warn!(connector = %c.name, "Azure Resource Manager token acquisition failed");
        return Vec::new();
    };
    let mut pages = Vec::new();
    let mut url = Some(format!(
        "https://management.azure.com/subscriptions/{}/providers/Microsoft.Network/applicationGateways?api-version=2024-05-01",
        urlencode(subscription.trim())
    ));
    for _ in 0..20 {
        let Some(u) = url.take() else {
            break;
        };
        let Ok(r) = client
            .get(&u)
            .header("Authorization", format!("Bearer {token}"))
            .send()
            .await
        else {
            break;
        };
        if !r.status().is_success() {
            tracing::warn!(connector = %c.name, status = %r.status(), "Azure applicationGateways list failed");
            break;
        }
        let Ok(json) = r.json::<serde_json::Value>().await else {
            break;
        };
        // Only follow ARM's own nextLink, so the bearer token never leaves ARM.
        url = json["nextLink"]
            .as_str()
            .filter(|n| n.starts_with("https://management.azure.com/"))
            .map(str::to_string);
        pages.push(json);
    }

    // Key Vault-referenced listener certificates: their public part, with
    // one vault token (the Key Vault connector's scope) for the whole run.
    let mut kv: std::collections::HashMap<String, KvCert> = Default::default();
    let secret_ids: std::collections::BTreeSet<String> =
        pages.iter().flat_map(appgw_keyvault_secret_ids).collect();
    let mut kv_token: Option<Option<String>> = None;
    for sid in secret_ids {
        let outcome = match keyvault_certificate_url(&sid) {
            Err(why) => KvCert::Unavailable(why),
            Ok(cert_url) => {
                if kv_token.is_none() {
                    kv_token = Some(
                        azure_token(
                            client,
                            tenant,
                            cid,
                            secret,
                            "https://vault.azure.net/.default",
                        )
                        .await,
                    );
                }
                match kv_token.as_ref().and_then(|t| t.as_deref()) {
                    None => KvCert::Unavailable(
                        "no Key Vault token for the connector's credentials".into(),
                    ),
                    Some(t) => fetch_keyvault_certificate(client, t, &cert_url).await,
                }
            }
        };
        if let KvCert::Unavailable(why) = &outcome {
            tracing::warn!(connector = %c.name, secret_id = %sid, reason = %why, "Key Vault certificate not readable");
        }
        kv.insert(sid, outcome);
    }

    pages.iter().flat_map(|p| appgw_rows(p, c, &kv)).collect()
}

/// A Key Vault certificate read for an Application Gateway listener: the
/// data-plane `GET certificates/{name}` body, or why it could not be read.
#[derive(Debug, Clone)]
pub(crate) enum KvCert {
    Read(serde_json::Value),
    Unavailable(String),
}

/// Key Vault hosts the connector sends its vault token to (Azure public
/// cloud, the scope it requests). Anything else is reported, not fetched.
const KEYVAULT_HOST_SUFFIX: &str = ".vault.azure.net";

/// The certificate object behind an Application Gateway `keyVaultSecretId`:
/// `https://kv.vault.azure.net/secrets/name[/version]` ->
/// `https://kv.vault.azure.net/certificates/name[/version]?api-version=7.4`
/// (a Key Vault certificate's secret and certificate share name and version).
pub(crate) fn keyvault_certificate_url(secret_id: &str) -> Result<String, String> {
    let rest = secret_id
        .trim()
        .strip_prefix("https://")
        .ok_or_else(|| "keyVaultSecretId is not an https URL".to_string())?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let host = host.to_ascii_lowercase();
    let label = host.strip_suffix(KEYVAULT_HOST_SUFFIX).unwrap_or("");
    if label.is_empty() || label.contains(['.', '@', ':']) {
        return Err(format!(
            "vault host {host} is not an Azure public-cloud Key Vault (*{KEYVAULT_HOST_SUFFIX}); not fetched"
        ));
    }
    let parts: Vec<&str> = path
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .split('/')
        .filter(|p| !p.is_empty())
        .collect();
    let ok = |s: &str| {
        !s.is_empty() && s.len() <= 127 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    match parts.as_slice() {
        ["secrets", name] if ok(name) => Ok(format!(
            "https://{host}/certificates/{name}?api-version=7.4"
        )),
        ["secrets", name, version] if ok(name) && ok(version) => Ok(format!(
            "https://{host}/certificates/{name}/{version}?api-version=7.4"
        )),
        _ => Err("keyVaultSecretId is not a Key Vault secret identifier".into()),
    }
}

async fn fetch_keyvault_certificate(client: &reqwest::Client, token: &str, url: &str) -> KvCert {
    let r = match client
        .get(url)
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => return KvCert::Unavailable(format!("Key Vault unreachable: {e}")),
    };
    let status = r.status();
    if !status.is_success() {
        return KvCert::Unavailable(keyvault_status_reason(status.as_u16()));
    }
    match r.json::<serde_json::Value>().await {
        Ok(j) => KvCert::Read(j),
        Err(_) => KvCert::Unavailable("Key Vault answered with a non-JSON body".into()),
    }
}

/// What a Key Vault status code means for reading a certificate.
pub(crate) fn keyvault_status_reason(status: u16) -> String {
    match status {
        401 | 403 => format!(
            "Key Vault denied the read (HTTP {status}): the connector's identity lacks \
             Microsoft.KeyVault/vaults/certificates/read (or a 'get' certificate access \
             policy) on this vault"
        ),
        404 => "Key Vault has no certificate object for this secret (HTTP 404): a PFX stored \
                as a plain secret has no public part QuantaWatch can read without the secret"
            .into(),
        s => format!("Key Vault returned HTTP {s}"),
    }
}

/// Every `keyVaultSecretId` an ARM `applicationGateways` page references.
fn appgw_keyvault_secret_ids(json: &serde_json::Value) -> Vec<String> {
    json["value"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|gw| {
            gw["properties"]["sslCertificates"]
                .as_array()
                .into_iter()
                .flatten()
        })
        .filter_map(|c| c["properties"]["keyVaultSecretId"].as_str())
        .filter(|s| !s.trim().is_empty())
        .map(|s| s.trim().to_string())
        .collect()
}

/// A certificate read from an Application Gateway (or the Key Vault behind
/// it), classified.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct AppGwCert {
    /// Signature algorithm (OID-resolved, e.g. `RSA-SHA256`).
    pub signature: String,
    /// Public-key algorithm, curve-qualified (`ECDSA P-256`, `RSA`).
    pub key: String,
    /// RSA modulus size, or the curve's field size for EC keys.
    pub key_bits: Option<u32>,
    pub not_after: Option<String>,
    pub subject: String,
    pub pqc: PqcStatus,
    /// Identity tags (`cert_sha256:`, `spki_sha256:`).
    pub ids: Vec<String>,
    /// A CA certificate (issues another certificate in the same bag, or is
    /// self-signed in a multi-certificate bag).
    pub ca: bool,
}

/// Classify every certificate in an Application Gateway blob (base64 PKCS#7
/// `publicCertData`, base64 DER `data`, or a Key Vault `cer`).
pub(crate) fn appgw_certs_from_b64(b64: &str) -> Vec<AppGwCert> {
    let compact: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
    let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(compact.as_bytes()) else {
        return Vec::new();
    };
    let ders = qw_scanner::certinfo::certificates_in(&bytes);
    let parsed: Vec<(String, String)> = ders.iter().filter_map(|d| x509_names(d)).collect();
    ders.iter()
        .filter_map(|der| {
            let summary = qw_scanner::classify_cert(der)?;
            let m = qw_scanner::certinfo::cert_metadata(der);
            use qw_scanner::certinfo::meta;
            let key = m
                .get(meta::PUBLIC_KEY_ALGORITHM)
                .cloned()
                .unwrap_or_else(|| "unknown".into());
            let key_bits = m
                .get(meta::PUBLIC_KEY_BITS)
                .and_then(|b| b.parse().ok())
                .or_else(|| curve_bits(&key));
            let (subject, issuer) = x509_names(der).unwrap_or_default();
            // CA: it issued another certificate in the bag, or it is the
            // self-signed top of a multi-certificate bag.
            let issues_other = parsed.iter().any(|(s, i)| *i == subject && *s != subject);
            let ca = issues_other || (ders.len() > 1 && subject == issuer);
            let ids = [meta::CERT_SHA256, meta::SPKI_SHA256]
                .iter()
                .filter_map(|k| m.get(*k).map(|v| format!("{k}:{v}")))
                .collect();
            Some(AppGwCert {
                signature: summary.algorithm,
                key,
                key_bits,
                not_after: m.get(meta::NOT_AFTER).cloned(),
                subject,
                pqc: summary.pqc_status,
                ids,
                ca,
            })
        })
        .collect()
}

/// `(subject, issuer)` of a DER certificate.
fn x509_names(der: &[u8]) -> Option<(String, String)> {
    let m = qw_scanner::certinfo::cert_metadata(der);
    use qw_scanner::certinfo::meta;
    Some((m.get(meta::SUBJECT)?.clone(), m.get(meta::ISSUER)?.clone()))
}

/// Field size of a named curve in a resolved key algorithm (`ECDSA P-384`).
fn curve_bits(key: &str) -> Option<u32> {
    let k = key.to_ascii_uppercase();
    [
        ("P-256", 256),
        ("P-384", 384),
        ("P-521", 521),
        ("SECP256K1", 256),
        ("ED25519", 256),
        ("ED448", 448),
    ]
    .iter()
    .find(|(n, _)| k.contains(n))
    .map(|(_, b)| *b)
}

/// Classify an Application Gateway `sslPolicy` (gateway-wide or from an SSL
/// profile). Returns `(status, minimum TLS, policy label)`.
///
/// Microsoft's TLS policy overview documents the predefined policies, Custom /
/// CustomV2 policies and the defaults, and mentions no post-quantum or hybrid
/// key exchange, so the best an App Gateway listener can be is
/// `ClassicalSecure`:
///   <https://learn.microsoft.com/en-us/azure/application-gateway/application-gateway-ssl-policy-overview>
///
/// * Predefined: `AppGwSslPolicy20150501` (TLS 1.0) and `20170401` (TLS 1.1)
///   are weak; `20170401S`, `20220101`, `20220101S` have a TLS 1.2 floor.
/// * Custom / CustomV2: by `minProtocolVersion`, demoted to weak if any 3DES /
///   RC4 / DES suite is enabled.
/// * Legacy `disabledSslProtocols`-only policies: `20150501` minus those.
/// * No policy: the read-only `defaultPredefinedSslPolicy` (gateways created
///   with API >= 2023-02-01 -> `AppGwSslPolicy20220101`); without it the
///   gateway predates that and defaults to `AppGwSslPolicy20150501`.
/// * Policy names this code does not know are `Unknown`.
pub fn appgw_policy_pqc(
    policy: &serde_json::Value,
    default_predefined: Option<&str>,
) -> (PqcStatus, Option<&'static str>, String) {
    fn predefined(name: &str) -> (PqcStatus, Option<&'static str>) {
        match name.to_ascii_lowercase().as_str() {
            "appgwsslpolicy20150501" => (PqcStatus::ClassicalWeak, Some("TLS1.0")),
            "appgwsslpolicy20170401" => (PqcStatus::ClassicalWeak, Some("TLS1.1")),
            "appgwsslpolicy20170401s" | "appgwsslpolicy20220101" | "appgwsslpolicy20220101s" => {
                (PqcStatus::ClassicalSecure, Some("TLS1.2"))
            }
            _ => (PqcStatus::Unknown, None),
        }
    }
    let strs = |v: &serde_json::Value| -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let ptype = policy["policyType"].as_str().unwrap_or("");
    let name = policy["policyName"].as_str().filter(|s| !s.is_empty());
    let min = policy["minProtocolVersion"]
        .as_str()
        .filter(|s| !s.is_empty());
    let ciphers = strs(&policy["cipherSuites"]);
    let disabled = strs(&policy["disabledSslProtocols"]);

    if ptype.eq_ignore_ascii_case("Predefined") || (ptype.is_empty() && name.is_some()) {
        let n = name.unwrap_or("UNKNOWN");
        let (s, t) = predefined(n);
        return (s, t, n.to_string());
    }
    if ptype.to_ascii_lowercase().starts_with("custom") || min.is_some() || !ciphers.is_empty() {
        let (mut s, t) = match min.unwrap_or("") {
            "TLSv1_0" => (PqcStatus::ClassicalWeak, Some("TLS1.0")),
            "TLSv1_1" => (PqcStatus::ClassicalWeak, Some("TLS1.1")),
            "TLSv1_2" => (PqcStatus::ClassicalSecure, Some("TLS1.2")),
            "TLSv1_3" => (PqcStatus::ClassicalSecure, Some("TLS1.3")),
            _ => (PqcStatus::Unknown, None),
        };
        if ciphers.iter().any(|cs| {
            let u = cs.to_ascii_uppercase();
            u.contains("3DES") || u.contains("RC4") || u.contains("_DES_")
        }) {
            s = PqcStatus::ClassicalWeak;
        }
        let kind = if ptype.is_empty() { "Custom" } else { ptype };
        return (s, t, format!("{kind}:{}", min.unwrap_or("unset")));
    }
    if !disabled.is_empty() {
        let off = |p: &str| disabled.iter().any(|d| d.eq_ignore_ascii_case(p));
        let (s, t) = if off("TLSv1_0") && off("TLSv1_1") {
            (PqcStatus::ClassicalSecure, Some("TLS1.2"))
        } else if off("TLSv1_0") {
            (PqcStatus::ClassicalWeak, Some("TLS1.1"))
        } else {
            (PqcStatus::ClassicalWeak, Some("TLS1.0"))
        };
        return (
            s,
            t,
            format!("AppGwSslPolicy20150501-disabled:{}", disabled.join(",")),
        );
    }
    let n = default_predefined.unwrap_or("AppGwSslPolicy20150501");
    let (s, t) = predefined(n);
    (s, t, format!("default:{n}"))
}

fn appgw_by_id<'a>(
    props: &'a serde_json::Value,
    list: &str,
    id: Option<&str>,
) -> Option<&'a serde_json::Value> {
    let id = id?;
    props[list]
        .as_array()?
        .iter()
        .find(|x| x["id"].as_str().is_some_and(|i| i.eq_ignore_ascii_case(id)))
}

/// The certificates behind one Application Gateway certificate entry, or
/// why their key algorithms cannot be read.
fn appgw_cert_entry(
    entry: &serde_json::Value,
    kv: &std::collections::HashMap<String, KvCert>,
) -> Result<Vec<AppGwCert>, String> {
    let p = &entry["properties"];
    if let Some(sid) = p["keyVaultSecretId"]
        .as_str()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return match kv.get(sid) {
            Some(KvCert::Read(j)) => {
                let certs = j["cer"]
                    .as_str()
                    .map(appgw_certs_from_b64)
                    .unwrap_or_default();
                if certs.is_empty() {
                    Err("Key Vault certificate has no parsable public part (cer)".into())
                } else {
                    Ok(certs)
                }
            }
            Some(KvCert::Unavailable(why)) => Err(why.clone()),
            None => Err("Key Vault certificate not fetched".into()),
        };
    }
    // Listener certificates carry `publicCertData` (base64 PKCS#7); trusted
    // root / client certificates carry `data` (base64 DER or PKCS#7).
    let blob = p["publicCertData"]
        .as_str()
        .or_else(|| p["data"].as_str())
        .filter(|s| !s.trim().is_empty());
    match blob {
        None => Err("the ARM response carries no certificate data for this entry".into()),
        Some(b) => {
            let certs = appgw_certs_from_b64(b);
            if certs.is_empty() {
                Err("certificate data did not parse as PKCS#7 or X.509".into())
            } else {
                Ok(certs)
            }
        }
    }
}

/// The leaf of a certificate bag: the first non-CA certificate, else the
/// first one.
fn appgw_leaf(certs: &[AppGwCert]) -> Option<&AppGwCert> {
    certs.iter().find(|c| !c.ca).or_else(|| certs.first())
}

/// Rows for one ARM `applicationGateways` list page: one per HTTPS listener
/// ([`appgw_listener_rows`]) and one per certificate the gateway holds
/// ([`appgw_certificate_rows`]).
fn appgw_rows(
    json: &serde_json::Value,
    c: &ConnectorConfig,
    kv: &std::collections::HashMap<String, KvCert>,
) -> Vec<AssetRow> {
    let mut out = appgw_listener_rows(json, c, kv);
    out.extend(appgw_certificate_rows(json, c, kv));
    out
}

/// One `certificate` row per certificate an Application Gateway holds —
/// listener certificates (`role:listener`, uploaded PKCS#7 or Key Vault),
/// backend trusted roots (`role:trusted-root`) and mTLS client CAs
/// (`role:trusted-client`) — with key algorithm, size / curve, signature
/// algorithm, expiry and fingerprints. A certificate whose public part
/// cannot be read gets one row saying why (`key-algorithm:unavailable`,
/// `cert-read:<reason>`), never a guess.
fn appgw_certificate_rows(
    json: &serde_json::Value,
    c: &ConnectorConfig,
    kv: &std::collections::HashMap<String, KvCert>,
) -> Vec<AssetRow> {
    let mut out = Vec::new();
    for gw in json["value"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let gw_name = gw["name"].as_str().unwrap_or("appgw");
        let props = &gw["properties"];
        for (list, role) in [
            ("sslCertificates", "listener"),
            ("trustedRootCertificates", "trusted-root"),
            ("trustedClientCertificates", "trusted-client"),
        ] {
            for entry in props[list].as_array().map(Vec::as_slice).unwrap_or(&[]) {
                let name = entry["name"].as_str().unwrap_or("certificate");
                let res_id = entry["id"].as_str().unwrap_or_default().to_string();
                let mut base = c.tags.clone();
                base.push(format!("gateway:{gw_name}"));
                base.push(format!("cert:{name}"));
                base.push(format!("role:{role}"));
                let kv_ref = entry["properties"]["keyVaultSecretId"]
                    .as_str()
                    .is_some_and(|s| !s.trim().is_empty());
                base.push(format!(
                    "cert-source:{}",
                    if kv_ref { "keyvault" } else { "uploaded" }
                ));
                if let Some(loc) = gw["location"].as_str() {
                    base.push(format!("location:{loc}"));
                }
                // Which listeners / SSL profiles / backends use it.
                let users = |coll: &str, field: &str| -> Vec<String> {
                    props[coll]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|x| {
                            let f = &x["properties"][field];
                            let hit = |v: &serde_json::Value| {
                                v["id"]
                                    .as_str()
                                    .is_some_and(|i| i.eq_ignore_ascii_case(&res_id))
                            };
                            hit(f) || f.as_array().is_some_and(|a| a.iter().any(hit))
                        })
                        .filter_map(|x| x["name"].as_str().map(str::to_string))
                        .collect()
                };
                for l in users("httpListeners", "sslCertificate") {
                    base.push(format!("listener:{l}"));
                }
                for p in users("sslProfiles", "trustedClientCertificates") {
                    base.push(format!("ssl-profile:{p}"));
                }
                for b in users("backendHttpSettingsCollection", "trustedRootCertificates") {
                    base.push(format!("backend:{b}"));
                }
                let slug = |s: &str| s.replace(['/', ' '], "-");
                match appgw_cert_entry(entry, kv) {
                    Ok(certs) => {
                        // The leaf (listener) or first certificate is the
                        // entry itself; the rest of a bag are `#<n>`.
                        let primary = appgw_leaf(&certs)
                            .and_then(|l| certs.iter().position(|x| x == l))
                            .filter(|_| role == "listener")
                            .unwrap_or(0);
                        for (i, cert) in certs.iter().enumerate() {
                            let mut tags = base.clone();
                            let chain = if role != "listener" || cert.ca {
                                "ca"
                            } else {
                                "leaf"
                            };
                            tags.push(format!("chain:{chain}"));
                            tags.push(format!("subject:{}", cert.subject));
                            tags.push(format!("algo:{}", cert.signature));
                            tags.push(format!("key:{}", cert.key));
                            if let Some(b) = cert.key_bits {
                                tags.push(format!("key_bits:{b}"));
                            }
                            if let Some(n) = &cert.not_after {
                                tags.push(format!("not_after:{n}"));
                            }
                            tags.extend(cert.ids.iter().cloned());
                            let (suffix, address) = if i == primary {
                                (String::new(), res_id.clone())
                            } else {
                                (format!("-{i}"), format!("{res_id}#{i}"))
                            };
                            out.push(AssetRow {
                                id: format!("azure-appgw-{gw_name}-{role}-{}{suffix}", slug(name)),
                                kind: "certificate".into(),
                                address,
                                environment: c.environment.clone(),
                                tags,
                                pqc_status: cert.pqc.to_string(),
                                tls_version: None,
                                last_scanned: Some(chrono::Utc::now()),
                                source: "azure".into(),
                            });
                        }
                    }
                    Err(why) => {
                        let mut tags = base.clone();
                        tags.push("key-algorithm:unavailable".into());
                        tags.push(format!("cert-read:{why}"));
                        out.push(AssetRow {
                            id: format!("azure-appgw-{gw_name}-{role}-{}", slug(name)),
                            kind: "certificate".into(),
                            address: res_id.clone(),
                            environment: c.environment.clone(),
                            tags,
                            pqc_status: PqcStatus::Unknown.to_string(),
                            tls_version: None,
                            last_scanned: Some(chrono::Utc::now()),
                            source: "azure".into(),
                        });
                    }
                }
            }
        }
    }
    out
}

/// One row per HTTPS listener from an ARM `applicationGateways` list page,
/// classified by its effective policy (listener SSL profile, else gateway),
/// tagged with its certificate's key and signature algorithms and expiry
/// (`cert-key:`, `cert-sig:`, `cert-not-after:`; `cert-key:unavailable` when
/// the certificate's public part could not be read).
fn appgw_listener_rows(
    json: &serde_json::Value,
    c: &ConnectorConfig,
    kv_certs: &std::collections::HashMap<String, KvCert>,
) -> Vec<AssetRow> {
    let by_id = appgw_by_id;
    let mut out = Vec::new();
    for gw in json["value"].as_array().map(Vec::as_slice).unwrap_or(&[]) {
        let gw_name = gw["name"].as_str().unwrap_or("appgw");
        let gw_id = gw["id"].as_str().unwrap_or_default();
        let props = &gw["properties"];
        let default_predef = props["defaultPredefinedSslPolicy"].as_str();
        for l in props["httpListeners"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[])
        {
            let lp = &l["properties"];
            if !lp["protocol"]
                .as_str()
                .is_some_and(|p| p.eq_ignore_ascii_case("https"))
            {
                continue;
            }
            let l_name = l["name"].as_str().unwrap_or("listener");
            let profile = by_id(props, "sslProfiles", lp["sslProfile"]["id"].as_str());
            let profile_policy = profile
                .map(|p| &p["properties"]["sslPolicy"])
                .filter(|p| p.as_object().is_some_and(|o| !o.is_empty()));
            let (pqc, min_tls, label) = appgw_policy_pqc(
                profile_policy.unwrap_or(&props["sslPolicy"]),
                default_predef,
            );

            let mut tags = c.tags.clone();
            tags.push(format!("policy:{label}"));
            tags.push(format!("gateway:{gw_name}"));
            tags.push(format!("listener:{l_name}"));
            if let Some(p) = profile.and_then(|p| p["name"].as_str()) {
                tags.push(format!("ssl-profile:{p}"));
            }
            if let Some(port) = by_id(props, "frontendPorts", lp["frontendPort"]["id"].as_str())
                .and_then(|p| p["properties"]["port"].as_u64())
            {
                tags.push(format!("port:{port}"));
            }
            if let Some(cert) = by_id(
                props,
                "sslCertificates",
                lp["sslCertificate"]["id"].as_str(),
            ) {
                if let Some(n) = cert["name"].as_str() {
                    tags.push(format!("cert:{n}"));
                }
                let kv = cert["properties"]["keyVaultSecretId"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty());
                tags.push(format!(
                    "cert-source:{}",
                    if kv { "keyvault" } else { "uploaded" }
                ));
                match appgw_cert_entry(cert, kv_certs) {
                    Ok(certs) => {
                        if let Some(leaf) = appgw_leaf(&certs) {
                            tags.push(format!(
                                "cert-key:{}{}",
                                leaf.key,
                                leaf.key_bits
                                    .filter(|_| leaf.key.eq_ignore_ascii_case("RSA"))
                                    .map(|b| format!("-{b}"))
                                    .unwrap_or_default()
                            ));
                            tags.push(format!("cert-sig:{}", leaf.signature));
                            if let Some(n) = &leaf.not_after {
                                tags.push(format!("cert-not-after:{n}"));
                            }
                        }
                    }
                    Err(_) => tags.push("cert-key:unavailable".into()),
                }
            }
            // mTLS: the client CAs the listener's SSL profile trusts.
            if let Some(p) = profile {
                for t in p["properties"]["trustedClientCertificates"]
                    .as_array()
                    .into_iter()
                    .flatten()
                {
                    if let Some(n) = by_id(props, "trustedClientCertificates", t["id"].as_str())
                        .and_then(|x| x["name"].as_str())
                    {
                        tags.push(format!("client-ca:{n}"));
                    }
                }
            }
            let mut hosts: Vec<&str> = lp["hostNames"]
                .as_array()
                .map(|a| a.iter().filter_map(|h| h.as_str()).collect())
                .unwrap_or_default();
            if let Some(h) = lp["hostName"].as_str() {
                hosts.push(h);
            }
            for h in hosts.into_iter().filter(|h| !h.is_empty()).take(10) {
                tags.push(format!("host:{h}"));
            }
            if let Some(sku) = props["sku"]["name"].as_str() {
                tags.push(format!("sku:{sku}"));
            }
            if let Some(loc) = gw["location"].as_str() {
                tags.push(format!("location:{loc}"));
            }
            out.push(AssetRow {
                id: format!("azure-appgw-{gw_name}-{l_name}"),
                kind: "app_gateway_listener".into(),
                address: l["id"]
                    .as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("{gw_id}/httpListeners/{l_name}")),
                environment: c.environment.clone(),
                tags,
                pqc_status: pqc.to_string(),
                tls_version: min_tls.map(str::to_string),
                last_scanned: Some(chrono::Utc::now()),
                source: "azure".into(),
            });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pqc_mapping() {
        assert_eq!(key_spec_to_pqc("RSA_2048"), PqcStatus::ClassicalSecure);
        assert_eq!(key_spec_to_pqc("ECC_NIST_P256"), PqcStatus::ClassicalSecure);
        assert_eq!(key_spec_to_pqc("SYMMETRIC_DEFAULT"), PqcStatus::PqcReady);
        assert_eq!(key_spec_to_pqc("ML_KEM_768"), PqcStatus::PqcReady);
    }

    #[test]
    fn sigv4_matches_aws_official_vector() {
        // AWS documented example (Signature Version 4 test suite, get-header-value-trim
        // adapted to the string-to-sign chain). We verify the HMAC signing-key
        // derivation + signature against the canonical AWS example.
        // https://docs.aws.amazon.com/general/latest/gr/sigv4-calculate-signature.html
        let k_date = hmac(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", b"20150830");
        let k_region = hmac(&k_date, b"us-east-1");
        let k_service = hmac(&k_region, b"iam");
        let k_signing = hmac(&k_service, b"aws4_request");
        // Expected signing key first bytes from the AWS docs example.
        assert_eq!(hex::encode(&k_signing)[..8], *"c4afb1cc");
    }

    #[test]
    fn query_sigv4_signs_form_headers() {
        let a = sigv4_query_authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "elasticloadbalancing",
            "elasticloadbalancing.us-east-1.amazonaws.com",
            "20150830T123600Z",
            "Action=DescribeLoadBalancers&Version=2015-12-01",
        );
        assert!(a.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/elasticloadbalancing/aws4_request"
        ));
        assert!(a.contains("SignedHeaders=content-type;host;x-amz-date,"));
        // Deterministic, and sensitive to the body.
        let b = sigv4_query_authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "elasticloadbalancing",
            "elasticloadbalancing.us-east-1.amazonaws.com",
            "20150830T123600Z",
            "Action=DescribeListeners&Version=2015-12-01",
        );
        assert_ne!(a, b);
    }

    // Example STS session token (AWS SigV4 test suite, post-sts-token).
    const STS_TOKEN: &str = "AQoDYXdzEPT//////////wEXAMPLEtc764bNrC9SAPBSM22wDOk4x4HIZ8j4FZTwdQWLWsKWHGBuFqwAeMicRXmxfpSPfIeoIYRqTflfKD8YUuwthAx7mSEI/qkPpKPi/kMcGdQrmGdeehM4IC1NtBmUpp2wUE8phUZampKsburEDy0KPkyQDYwT7WZ0wq5VSXDvp75YU9HFvlRd8Tx6q6fE8YQcHNVXAkiY9q6d+xo0rKwT38xVqr7ZD0u0iPPkUL64lIZbqBAz+scqKmlzm8FDrypNC9Yjc8fPOLn9FX9KSYvKTr4rvx3iSIlTJabIQwj2ICCR/oLxBA==";
    const AK: &str = "AKIDEXAMPLE";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    /// Every request shape, with and without temporary credentials, matches
    /// botocore's SigV4 signer byte for byte (reference values generated with
    /// botocore 1.44 at 2015-08-30T12:36:00Z; the no-token GET is also the
    /// AWS test-suite `get-vanilla` vector).
    #[test]
    fn sigv4_matches_botocore_with_and_without_session_token() {
        let json = |token| {
            sigv4_authorization(
                AK,
                SK,
                token,
                "us-east-1",
                "kms",
                "kms.us-east-1.amazonaws.com",
                "TrentService.ListKeys",
                "20150830T123600Z",
                "{}",
            )
        };
        let query = |token| {
            sigv4_query_authorization(
                AK,
                SK,
                token,
                "us-east-1",
                "elasticloadbalancing",
                "elasticloadbalancing.us-east-1.amazonaws.com",
                "20150830T123600Z",
                "Action=DescribeLoadBalancers&Version=2015-12-01",
            )
        };
        let get = |token| {
            sigv4_get_authorization(
                AK,
                SK,
                token,
                "us-east-1",
                "service",
                "example.amazonaws.com",
                "/",
                &[],
                "20150830T123600Z",
            )
        };
        assert_eq!(
            json(None),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/kms/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-target, \
             Signature=07499af8ab2ef3d35030bf049520b6c0de4a040bfc6c24cd89fc4dab8a531f56"
        );
        assert_eq!(
            json(Some(STS_TOKEN)),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/kms/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-security-token;x-amz-target, \
             Signature=d57327c3a5c3f5bfab1850d4974736239c67a5d3646262393575a44dce56fdc2"
        );
        assert_eq!(
            query(None),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/elasticloadbalancing/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date, \
             Signature=f2b825dc2705cbae7af699092854f77faa20c609116c8d089262bebceb589a75"
        );
        assert_eq!(
            query(Some(STS_TOKEN)),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/elasticloadbalancing/aws4_request, \
             SignedHeaders=content-type;host;x-amz-date;x-amz-security-token, \
             Signature=b24edae87ddefaa3b07ea84353bb31332d059275b1321c4a9f2f4e49226f6d2d"
        );
        assert_eq!(
            get(None),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(
            get(Some(STS_TOKEN)),
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date;x-amz-security-token, \
             Signature=c8db8b9676d526f735dac5330f17623554c6cad1e2980d321903e9a3884c051b"
        );
    }

    #[test]
    fn aws_credentials_read_optional_session_token() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(name, _)| *name == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let long_lived = AwsCredentials::from_vars(env(&[
            ("AWS_ACCESS_KEY_ID", AK),
            ("AWS_SECRET_ACCESS_KEY", SK),
        ]))
        .unwrap();
        assert_eq!(long_lived.session_token, None);

        let temporary = AwsCredentials::from_vars(env(&[
            ("AWS_ACCESS_KEY_ID", "ASIAEXAMPLE"),
            ("AWS_SECRET_ACCESS_KEY", SK),
            ("AWS_SESSION_TOKEN", " token-value \n"),
        ]))
        .unwrap();
        assert_eq!(temporary.access_key, "ASIAEXAMPLE");
        assert_eq!(temporary.session_token.as_deref(), Some("token-value"));

        // An empty token (e.g. an exported-but-unset variable) is no token.
        let empty = AwsCredentials::from_vars(env(&[
            ("AWS_ACCESS_KEY_ID", AK),
            ("AWS_SECRET_ACCESS_KEY", SK),
            ("AWS_SESSION_TOKEN", "  "),
        ]))
        .unwrap();
        assert_eq!(empty.session_token, None);

        // A token alone, or a key without its secret, is not usable.
        assert!(AwsCredentials::from_vars(env(&[("AWS_SESSION_TOKEN", STS_TOKEN)])).is_none());
        assert!(AwsCredentials::from_vars(env(&[("AWS_ACCESS_KEY_ID", AK)])).is_none());
        assert!(AwsCredentials::from_vars(env(&[
            ("AWS_ACCESS_KEY_ID", AK),
            ("AWS_SECRET_ACCESS_KEY", "")
        ]))
        .is_none());
    }

    #[test]
    fn temporary_credentials_send_the_security_token_header() {
        let creds = AwsCredentials {
            access_key: "ASIAEXAMPLE".into(),
            secret_key: SK.into(),
            session_token: Some("tok".into()),
        };
        let client = reqwest::Client::new();
        let req = with_token(client.get("https://example.amazonaws.com/"), &creds)
            .build()
            .unwrap();
        assert_eq!(req.headers()["x-amz-security-token"], "tok");

        let long_lived = AwsCredentials {
            session_token: None,
            ..creds
        };
        let req = with_token(client.get("https://example.amazonaws.com/"), &long_lived)
            .build()
            .unwrap();
        assert!(req.headers().get("x-amz-security-token").is_none());
    }

    #[test]
    fn elb_policies_are_classified() {
        assert_eq!(
            elb_policy_pqc("ELBSecurityPolicy-TLS13-1-2-PQ-2025-09").0,
            PqcStatus::Hybrid
        );
        assert_eq!(
            elb_policy_pqc("ELBSecurityPolicy-TLS13-1-2-2021-06").0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            elb_policy_pqc("ELBSecurityPolicy-TLS-1-2-Ext-2018-06").0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            elb_policy_pqc("ELBSecurityPolicy-2016-08").0,
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            elb_policy_pqc("ELBSecurityPolicy-TLS13-1-0-2021-06").0,
            PqcStatus::ClassicalWeak
        );
    }

    #[test]
    fn elb_listener_xml_is_parsed() {
        let xml = r#"<DescribeListenersResponse><DescribeListenersResult><Listeners>
          <member><Port>443</Port><Protocol>HTTPS</Protocol>
            <Certificates><member><CertificateArn>arn:cert</CertificateArn></member></Certificates>
            <SslPolicy>ELBSecurityPolicy-TLS13-1-2-PQ-2025-09</SslPolicy>
            <ListenerArn>arn:aws:elasticloadbalancing:us-east-1:1:listener/app/web/1/a</ListenerArn>
            <DefaultActions><member><Type>forward</Type></member></DefaultActions></member>
          <member><Port>80</Port><Protocol>HTTP</Protocol>
            <ListenerArn>arn:aws:elasticloadbalancing:us-east-1:1:listener/app/web/1/b</ListenerArn></member>
          <member><Port>8443</Port><Protocol>TLS</Protocol>
            <SslPolicy>ELBSecurityPolicy-2016-08</SslPolicy>
            <ListenerArn>arn:aws:elasticloadbalancing:us-east-1:1:listener/net/nlb/2/c</ListenerArn></member>
        </Listeners></DescribeListenersResult></DescribeListenersResponse>"#;
        assert_eq!(xml_members(xml, "Listeners").len(), 3);
        let cfg = ConnectorConfig {
            name: "aws".into(),
            connector_type: "aws".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: vec![],
        };
        let rows = elb_listener_rows(xml, "web", &cfg);
        assert_eq!(rows.len(), 2, "HTTP listener is skipped");
        assert_eq!(rows[0].pqc_status, "hybrid");
        assert!(rows[0].tags.contains(&"port:443".to_string()));
        assert_eq!(rows[1].pqc_status, "classical_weak");
        assert_eq!(rows[1].tls_version.as_deref(), Some("TLS1.0"));
    }

    fn cfg(kind: &str, tags: Vec<&str>, endpoints: Vec<&str>) -> ConnectorConfig {
        ConnectorConfig {
            name: kind.into(),
            connector_type: kind.into(),
            environment: "prod".into(),
            endpoints: endpoints.into_iter().map(String::from).collect(),
            tags: tags.into_iter().map(String::from).collect(),
        }
    }

    fn has(row: &AssetRow, tag: &str) -> bool {
        row.tags.iter().any(|t| t == tag)
    }

    #[test]
    fn sigv4_get_matches_aws_test_suite() {
        // AWS SigV4 test suite: get-vanilla and get-vanilla-query-order-key-case.
        let vanilla = sigv4_get_authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "service",
            "example.amazonaws.com",
            "/",
            &[],
            "20150830T123600Z",
        );
        assert_eq!(
            vanilla,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        let ordered = sigv4_get_authorization(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            None,
            "us-east-1",
            "service",
            "example.amazonaws.com",
            "/",
            &[("Param2", "value2"), ("Param1", "value1")],
            "20150830T123600Z",
        );
        assert!(ordered.ends_with(
            "Signature=b97d918cfa904a5beff61c982a1b6f458b799221646efd99d3219ec94cdf2500"
        ));
        assert_eq!(
            canonical_query(&[("Marker", "E2 X/Y"), ("MaxItems", "100")]),
            "Marker=E2%20X%2FY&MaxItems=100"
        );
    }

    #[test]
    fn xml_elements_respect_nesting() {
        let xml = "<a><b>1</b><b><b>2</b></b></a><b>3</b>";
        assert_eq!(xml_elements(xml, "b"), vec!["1", "<b>2</b>", "3"]);
        assert_eq!(
            xml_without("<x><Id>1</Id><O><Id>2</Id></O></x>", &["O"]),
            "<x><Id>1</Id></x>"
        );
    }

    #[test]
    fn cloudfront_policies_are_classified() {
        assert_eq!(
            cloudfront_policy_pqc("TLSv1.3_2025", false),
            (PqcStatus::Hybrid, Some("TLS1.3"))
        );
        for p in [
            "TLSv1.2_2018",
            "TLSv1.2_2019",
            "TLSv1.2_2021",
            "TLSv1.2_2025",
        ] {
            assert_eq!(
                cloudfront_policy_pqc(p, false),
                (PqcStatus::Hybrid, Some("TLS1.2")),
                "{p}"
            );
        }
        assert_eq!(
            cloudfront_policy_pqc("TLSv1.1_2016", false).0,
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            cloudfront_policy_pqc("TLSv1_2016", false),
            (PqcStatus::ClassicalWeak, Some("TLS1.0"))
        );
        assert_eq!(
            cloudfront_policy_pqc("SSLv3", false).0,
            PqcStatus::ClassicalWeak
        );
        // Default *.cloudfront.net cert forces TLSv1 whatever is configured.
        assert_eq!(
            cloudfront_policy_pqc("TLSv1.2_2021", true),
            (PqcStatus::ClassicalWeak, Some("TLS1.0"))
        );
        // Unknown names are never assumed post-quantum.
        assert_eq!(
            cloudfront_policy_pqc("TLSv1.4_2030", false),
            (PqcStatus::Unknown, None)
        );

        assert_eq!(
            cloudfront_origin_pqc("https-only", &["TLSv1.2"], false),
            (PqcStatus::ClassicalSecure, Some("TLS1.2"))
        );
        assert_eq!(
            cloudfront_origin_pqc("https-only", &["TLSv1", "TLSv1.1", "TLSv1.2"], false),
            (PqcStatus::ClassicalWeak, Some("TLS1.0"))
        );
        assert_eq!(
            cloudfront_origin_pqc("http-only", &[], false),
            (PqcStatus::ClassicalWeak, None)
        );
        assert_eq!(
            cloudfront_origin_pqc("match-viewer", &["TLSv1.2"], true),
            (PqcStatus::ClassicalWeak, None)
        );
        assert_eq!(
            cloudfront_origin_pqc("match-viewer", &["TLSv1.2"], false).0,
            PqcStatus::ClassicalSecure
        );
    }

    // Shaped like the ListDistributions response in the CloudFront API reference.
    const CLOUDFRONT_LIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<DistributionList xmlns="http://cloudfront.amazonaws.com/doc/2020-05-31/">
  <Marker></Marker><NextMarker>EDFDVBD6EXAMPLE</NextMarker><MaxItems>100</MaxItems>
  <IsTruncated>true</IsTruncated><Quantity>2</Quantity>
  <Items>
    <DistributionSummary>
      <Id>EDFDVBD6EXAMPLE</Id>
      <ARN>arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE</ARN>
      <Status>Deployed</Status>
      <DomainName>d111111abcdef8.cloudfront.net</DomainName>
      <Aliases><Quantity>2</Quantity><Items><CNAME>www.example.com</CNAME><CNAME>example.com</CNAME></Items></Aliases>
      <Origins><Quantity>2</Quantity><Items>
        <Origin><Id>api-origin</Id><DomainName>api.example.com</DomainName><OriginPath></OriginPath>
          <CustomHeaders><Quantity>0</Quantity></CustomHeaders>
          <CustomOriginConfig><HTTPPort>80</HTTPPort><HTTPSPort>443</HTTPSPort>
            <OriginProtocolPolicy>https-only</OriginProtocolPolicy>
            <OriginSslProtocols><Quantity>1</Quantity><Items><SslProtocol>TLSv1.2</SslProtocol></Items></OriginSslProtocols>
          </CustomOriginConfig></Origin>
        <Origin><Id>s3-assets</Id><DomainName>assets.s3.us-east-1.amazonaws.com</DomainName>
          <S3OriginConfig><OriginAccessIdentity></OriginAccessIdentity></S3OriginConfig></Origin>
      </Items></Origins>
      <DefaultCacheBehavior><TargetOriginId>api-origin</TargetOriginId>
        <TrustedSigners><Enabled>false</Enabled><Quantity>0</Quantity></TrustedSigners>
        <ViewerProtocolPolicy>redirect-to-https</ViewerProtocolPolicy></DefaultCacheBehavior>
      <CacheBehaviors><Quantity>0</Quantity></CacheBehaviors>
      <Comment></Comment><PriceClass>PriceClass_All</PriceClass><Enabled>true</Enabled>
      <ViewerCertificate>
        <CloudFrontDefaultCertificate>false</CloudFrontDefaultCertificate>
        <ACMCertificateArn>arn:aws:acm:us-east-1:123456789012:certificate/abcd-1234</ACMCertificateArn>
        <SSLSupportMethod>sni-only</SSLSupportMethod>
        <MinimumProtocolVersion>TLSv1.2_2021</MinimumProtocolVersion>
        <CertificateSource>acm</CertificateSource>
      </ViewerCertificate>
    </DistributionSummary>
    <DistributionSummary>
      <Id>E2LEGACYEXAMPLE</Id>
      <ARN>arn:aws:cloudfront::123456789012:distribution/E2LEGACYEXAMPLE</ARN>
      <DomainName>d222222abcdef8.cloudfront.net</DomainName>
      <Aliases><Quantity>0</Quantity></Aliases>
      <Origins><Quantity>1</Quantity><Items>
        <Origin><Id>legacy</Id><DomainName>legacy.example.com</DomainName>
          <CustomOriginConfig><OriginProtocolPolicy>match-viewer</OriginProtocolPolicy>
            <OriginSslProtocols><Quantity>1</Quantity><Items><SslProtocol>TLSv1.2</SslProtocol></Items></OriginSslProtocols>
          </CustomOriginConfig></Origin>
      </Items></Origins>
      <DefaultCacheBehavior><ViewerProtocolPolicy>allow-all</ViewerProtocolPolicy></DefaultCacheBehavior>
      <Enabled>false</Enabled>
      <ViewerCertificate>
        <CloudFrontDefaultCertificate>true</CloudFrontDefaultCertificate>
        <MinimumProtocolVersion>TLSv1.2_2021</MinimumProtocolVersion>
        <CertificateSource>cloudfront</CertificateSource>
      </ViewerCertificate>
    </DistributionSummary>
  </Items>
</DistributionList>"#;

    #[test]
    fn cloudfront_xml_is_parsed() {
        let rows = cloudfront_rows(CLOUDFRONT_LIST, &cfg("aws", vec!["team:web"], vec![]));
        // 2 distributions + 2 custom origins (the S3 origin is skipped).
        assert_eq!(rows.len(), 4);

        let d = &rows[0];
        assert_eq!(d.id, "aws-cloudfront-EDFDVBD6EXAMPLE");
        assert_eq!(d.kind, "cdn_distribution");
        assert_eq!(
            d.address,
            "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE"
        );
        assert_eq!(d.pqc_status, "hybrid");
        assert_eq!(d.tls_version.as_deref(), Some("TLS1.2"));
        for t in [
            "team:web",
            "policy:TLSv1.2_2021",
            "cert-source:acm",
            "cert:arn:aws:acm:us-east-1:123456789012:certificate/abcd-1234",
            "ssl-support:sni-only",
            "pq-kex:X25519MLKEM768",
            "classical-fallback:TLS1.2",
            "viewer-protocol:redirect-to-https",
            "domain:d111111abcdef8.cloudfront.net",
            "alias:www.example.com",
            "alias:example.com",
        ] {
            assert!(has(d, t), "missing {t}: {:?}", d.tags);
        }
        assert!(!has(d, "disabled"));

        let o = &rows[1];
        assert_eq!(o.id, "aws-cloudfront-EDFDVBD6EXAMPLE-origin-api-origin");
        assert_eq!(o.kind, "cdn_origin");
        assert_eq!(o.address, "api.example.com");
        assert_eq!(o.pqc_status, "classical_secure");
        assert!(has(o, "origin-protocol:https-only"));

        let legacy = &rows[2];
        assert_eq!(legacy.pqc_status, "classical_weak");
        assert_eq!(legacy.tls_version.as_deref(), Some("TLS1.0"));
        assert!(has(legacy, "cert-source:cloudfront-default"));
        assert!(has(legacy, "policy:TLSv1"));
        assert!(has(legacy, "viewer-http:allowed"));
        assert!(has(legacy, "disabled"));

        let lo = &rows[3];
        assert_eq!(lo.pqc_status, "classical_weak");
        assert!(has(lo, "plaintext"));

        assert_eq!(
            cloudfront_next_marker(CLOUDFRONT_LIST).as_deref(),
            Some("EDFDVBD6EXAMPLE")
        );
        assert_eq!(
            cloudfront_next_marker(
                "<DistributionList><IsTruncated>false</IsTruncated></DistributionList>"
            ),
            None
        );
    }

    #[test]
    fn appgw_policies_are_classified() {
        use serde_json::json;
        let p = |v| appgw_policy_pqc(&v, None);
        assert_eq!(
            p(json!({"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101S"})),
            (
                PqcStatus::ClassicalSecure,
                Some("TLS1.2"),
                "AppGwSslPolicy20220101S".into()
            )
        );
        assert_eq!(
            p(json!({"policyType": "Predefined", "policyName": "AppGwSslPolicy20170401"})).0,
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            p(json!({"policyType": "CustomV2", "minProtocolVersion": "TLSv1_3"})).1,
            Some("TLS1.3")
        );
        assert_eq!(
            p(
                json!({"policyType": "Custom", "minProtocolVersion": "TLSv1_2",
                     "cipherSuites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                                      "TLS_RSA_WITH_3DES_EDE_CBC_SHA"]})
            )
            .0,
            PqcStatus::ClassicalWeak
        );
        assert_eq!(
            p(json!({"disabledSslProtocols": ["TLSv1_0", "TLSv1_1"]})).0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            p(json!({"disabledSslProtocols": ["TLSv1_0"]})).1,
            Some("TLS1.1")
        );
        // No policy: pre-2023-02-01 gateways default to AppGwSslPolicy20150501...
        assert_eq!(
            p(json!(null)),
            (
                PqcStatus::ClassicalWeak,
                Some("TLS1.0"),
                "default:AppGwSslPolicy20150501".into()
            )
        );
        // ...newer ones expose defaultPredefinedSslPolicy.
        assert_eq!(
            appgw_policy_pqc(&json!({}), Some("AppGwSslPolicy20220101")).0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            p(json!({"policyType": "Predefined", "policyName": "AppGwSslPolicy20990101"})).0,
            PqcStatus::Unknown
        );
    }

    #[test]
    fn appgw_json_is_parsed() {
        // Shaped like ARM `GET .../Microsoft.Network/applicationGateways`.
        let gw = "/subscriptions/sub1/resourceGroups/rg/providers/Microsoft.Network/applicationGateways/agw1";
        let json = serde_json::json!({
          "value": [{
            "name": "agw1", "id": gw, "location": "eastus",
            "properties": {
              "sku": {"name": "WAF_v2", "tier": "WAF_v2"},
              "sslPolicy": {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"},
              "sslCertificates": [
                {"id": format!("{gw}/sslCertificates/kvcert"), "name": "kvcert",
                 "properties": {"keyVaultSecretId": "https://kv.vault.azure.net/secrets/c"}}
              ],
              "frontendPorts": [
                {"id": format!("{gw}/frontendPorts/p443"), "name": "p443", "properties": {"port": 443}},
                {"id": format!("{gw}/frontendPorts/p8443"), "name": "p8443", "properties": {"port": 8443}}
              ],
              "sslProfiles": [
                {"id": format!("{gw}/sslProfiles/strict"), "name": "strict",
                 "properties": {"sslPolicy": {"policyType": "CustomV2", "minProtocolVersion": "TLSv1_3"}}}
              ],
              "httpListeners": [
                {"id": format!("{gw}/httpListeners/public"), "name": "public",
                 "properties": {"protocol": "Https", "hostName": "www.example.com",
                   "frontendPort": {"id": format!("{gw}/frontendPorts/p443")},
                   "sslCertificate": {"id": format!("{gw}/sslCertificates/kvcert")}}},
                {"id": format!("{gw}/httpListeners/api"), "name": "api",
                 "properties": {"protocol": "Https",
                   "frontendPort": {"id": format!("{gw}/frontendPorts/p8443")},
                   "sslProfile": {"id": format!("{gw}/sslProfiles/strict")}}},
                {"id": format!("{gw}/httpListeners/plain"), "name": "plain",
                 "properties": {"protocol": "Http"}}
              ]
            }
          }],
          "nextLink": null
        });
        let rows = appgw_listener_rows(&json, &cfg("azure", vec![], vec![]), &Default::default());
        assert_eq!(rows.len(), 2, "HTTP listener is skipped");
        let public = &rows[0];
        assert_eq!(public.id, "azure-appgw-agw1-public");
        assert_eq!(public.kind, "app_gateway_listener");
        assert_eq!(public.address, format!("{gw}/httpListeners/public"));
        assert_eq!(public.pqc_status, "classical_weak");
        for t in [
            "policy:AppGwSslPolicy20150501",
            "port:443",
            "cert:kvcert",
            "cert-source:keyvault",
            "host:www.example.com",
            "sku:WAF_v2",
            "location:eastus",
        ] {
            assert!(has(public, t), "missing {t}: {:?}", public.tags);
        }
        let api = &rows[1];
        assert_eq!(api.pqc_status, "classical_secure", "SSL profile overrides");
        assert_eq!(api.tls_version.as_deref(), Some("TLS1.3"));
        assert!(has(api, "ssl-profile:strict"));
        assert!(has(api, "port:8443"));
        // The Key Vault certificate was never fetched: said, not guessed.
        assert!(has(public, "cert-key:unavailable"));
    }

    /// The generated fixtures in `testdata/azure` (see its README).
    fn appgw_fixture() -> (serde_json::Value, std::collections::HashMap<String, KvCert>) {
        let list: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/azure/appgw-list.json")).unwrap();
        let kv_body: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/azure/keyvault-certificate.json"))
                .unwrap();
        let kv = std::collections::HashMap::from([
            (
                "https://kv-edge.vault.azure.net/secrets/api-cert/".to_string(),
                KvCert::Read(kv_body),
            ),
            (
                "https://kv-locked.vault.azure.net/secrets/legacy-cert/0123456789abcdef0123456789abcdef"
                    .to_string(),
                KvCert::Unavailable(keyvault_status_reason(403)),
            ),
        ]);
        (list, kv)
    }

    #[test]
    fn appgw_secret_ids_map_to_keyvault_certificates() {
        let (list, _) = appgw_fixture();
        let ids = appgw_keyvault_secret_ids(&list);
        assert_eq!(ids.len(), 2);
        assert_eq!(
            keyvault_certificate_url("https://kv-edge.vault.azure.net/secrets/api-cert/").unwrap(),
            "https://kv-edge.vault.azure.net/certificates/api-cert?api-version=7.4"
        );
        assert_eq!(
            keyvault_certificate_url("https://KV-1.vault.azure.net/secrets/c/0123abcd").unwrap(),
            "https://kv-1.vault.azure.net/certificates/c/0123abcd?api-version=7.4"
        );
        // The vault token is only ever sent to a Key Vault host.
        for bad in [
            "http://kv.vault.azure.net/secrets/c",
            "https://evil.example.com/secrets/c",
            "https://evil.example.com@kv.vault.azure.net/secrets/c",
            "https://a.b.vault.azure.net/secrets/c",
            "https://kv.vault.azure.net:8443/secrets/c",
            "https://kv.vault.azure.net/keys/c",
            "https://kv.vault.azure.net/secrets/../../x",
        ] {
            assert!(keyvault_certificate_url(bad).is_err(), "{bad}");
        }
        assert!(keyvault_status_reason(403).contains("certificates/read"));
        assert!(keyvault_status_reason(404).contains("404"));
    }

    #[test]
    fn appgw_certificates_are_read_from_pkcs7_der_and_key_vault() {
        let (list, kv) = appgw_fixture();
        let rows = appgw_rows(&list, &cfg("azure", vec![], vec![]), &kv);
        let row = |id: &str| {
            rows.iter().find(|r| r.id == id).unwrap_or_else(|| {
                panic!(
                    "no row {id}: {:?}",
                    rows.iter().map(|r| &r.id).collect::<Vec<_>>()
                )
            })
        };

        // Uploaded PKCS#7 bag: the leaf and its root, each classified.
        let leaf = row("azure-appgw-agw-edge-listener-uploaded-www");
        assert_eq!(leaf.kind, "certificate");
        assert!(leaf.address.ends_with("/sslCertificates/uploaded-www"));
        for t in [
            "role:listener",
            "chain:leaf",
            "cert-source:uploaded",
            "subject:CN=www.example.com",
            "algo:RSA-SHA256",
            "key:ECDSA P-256",
            "key_bits:256",
            "not_after:2028-01-09T07:47:05+00:00",
            "cert_sha256:bf02e67800318d1e8b25b59a8d434a6b2634b7066a36fb7451983a9d71211da2",
            "listener:www-https",
            "gateway:agw-edge",
        ] {
            assert!(has(leaf, t), "missing {t}: {:?}", leaf.tags);
        }
        assert_eq!(leaf.pqc_status, "classical_secure");
        let root = rows
            .iter()
            .find(|r| {
                r.id.starts_with("azure-appgw-agw-edge-listener-uploaded-www-")
            })
            .expect("root in the bag");
        assert!(has(root, "chain:ca"));
        assert!(has(root, "key:RSA"));
        assert!(has(root, "key_bits:3072"));
        assert!(root.address.contains("#"));

        // Key Vault reference, readable: the vault certificate's public part.
        let api = row("azure-appgw-agw-edge-listener-kv-api");
        for t in [
            "cert-source:keyvault",
            "key:ECDSA P-384",
            "key_bits:384",
            "algo:ECDSA-SHA384",
            "not_after:2027-12-08T07:47:07+00:00",
            "cert_sha256:58071500be9060b3b9dd88ade4fdf16ac63e74bd196c0992805a6487fc5095a3",
        ] {
            assert!(has(api, t), "missing {t}: {:?}", api.tags);
        }

        // Key Vault reference, not readable: one row per certificate saying so.
        let legacy = row("azure-appgw-agw-edge-listener-kv-legacy");
        assert_eq!(legacy.pqc_status, "unknown");
        assert!(has(legacy, "key-algorithm:unavailable"));
        assert!(legacy
            .tags
            .iter()
            .any(|t| t.starts_with("cert-read:Key Vault denied the read (HTTP 403)")));
        assert!(!legacy.tags.iter().any(|t| t.starts_with("key:")));

        // Backend trusted root (DER) and mTLS client CA (RSA-1024 / SHA-1).
        let tr = row("azure-appgw-agw-edge-trusted-root-backend-root");
        assert!(has(tr, "backend:backend-tls"));
        assert!(has(tr, "chain:ca"));
        assert!(has(tr, "key_bits:3072"));
        let client = row("azure-appgw-agw-edge-trusted-client-legacy-client-ca");
        assert!(has(client, "ssl-profile:mtls"));
        assert!(has(client, "algo:RSA-SHA1"));
        assert!(has(client, "key_bits:1024"));
        assert_eq!(client.pqc_status, "classical_weak");
        assert!(has(
            client,
            "cert_sha256:d8ce83b7e0b0958e0eb3d2d092e6bc1228db0d5353586583a6225163cadd459e"
        ));

        // Listeners carry their certificate's algorithms (or say they can't).
        let l = |n: &str| row(&format!("azure-appgw-agw-edge-{n}"));
        assert_eq!(l("www-https").kind, "app_gateway_listener");
        assert!(has(l("www-https"), "cert-key:ECDSA P-256"));
        assert!(has(l("www-https"), "cert-sig:RSA-SHA256"));
        assert!(has(l("api-https"), "cert-key:ECDSA P-384"));
        assert!(has(l("api-https"), "client-ca:legacy-client-ca"));
        assert_eq!(l("api-https").tls_version.as_deref(), Some("TLS1.3"));
        assert!(has(l("legacy-https"), "cert-key:unavailable"));
        assert_eq!(
            rows.iter()
                .filter(|r| r.kind == "app_gateway_listener")
                .count(),
            3,
            "the HTTP listener is skipped"
        );
        assert_eq!(rows.iter().filter(|r| r.kind == "certificate").count(), 6);
    }

    #[test]
    fn gcp_policies_are_classified() {
        let before = chrono::NaiveDate::from_ymd_opt(2026, 6, 1).unwrap();
        let after = chrono::NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        let later = chrono::NaiveDate::from_ymd_opt(2027, 12, 1).unwrap();
        let g = |profile, min, pq, day| gcp_ssl_policy_pqc(profile, min, &[], pq, day);
        assert_eq!(
            g("MODERN", "TLS_1_2", Some("ENABLED"), before),
            (PqcStatus::Hybrid, "TLS1.2")
        );
        assert_eq!(
            g("MODERN", "TLS_1_2", Some("DEFAULT"), before).0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            g("MODERN", "TLS_1_2", Some("DEFAULT"), after).0,
            PqcStatus::Hybrid
        );
        assert_eq!(g("MODERN", "TLS_1_2", None, after).0, PqcStatus::Hybrid);
        assert_eq!(
            g("RESTRICTED", "TLS_1_2", Some("DEFERRED"), after).0,
            PqcStatus::ClassicalSecure
        );
        assert_eq!(
            g("RESTRICTED", "TLS_1_2", Some("DEFERRED"), later).0,
            PqcStatus::Hybrid
        );
        // RESTRICTED drops TLS 1.0/1.1 suites, so its floor is TLS 1.2.
        assert_eq!(
            g("RESTRICTED", "TLS_1_0", Some("ENABLED"), after),
            (PqcStatus::Hybrid, "TLS1.2")
        );
        assert_eq!(
            g("RESTRICTED", "TLS_1_3", Some("ENABLED"), after).1,
            "TLS1.3"
        );
        // Google's default policy: COMPATIBLE with a TLS 1.0 floor.
        assert_eq!(
            g("COMPATIBLE", "TLS_1_0", None, after),
            (PqcStatus::ClassicalWeak, "TLS1.0")
        );
        assert_eq!(
            gcp_ssl_policy_pqc(
                "CUSTOM",
                "TLS_1_2",
                &["TLS_RSA_WITH_3DES_EDE_CBC_SHA"],
                Some("ENABLED"),
                after
            )
            .0,
            PqcStatus::ClassicalWeak
        );
    }

    #[test]
    fn gcp_lb_json_is_parsed() {
        // Shaped like Compute `aggregated/sslPolicies`, `aggregated/targetHttpsProxies`
        // and `global/targetSslProxies` responses.
        let pol = serde_json::json!({
          "kind": "compute#sslPoliciesAggregatedList",
          "items": {
            "global": {"sslPolicies": [
              {"name": "modern-pq", "profile": "MODERN", "minTlsVersion": "TLS_1_2",
               "postQuantumKeyExchange": "ENABLED",
               "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/global/sslPolicies/modern-pq"}
            ]},
            "regions/us-central1": {"sslPolicies": [
              {"name": "legacy", "profile": "COMPATIBLE", "minTlsVersion": "TLS_1_0",
               "region": "https://www.googleapis.com/compute/v1/projects/p1/regions/us-central1",
               "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/regions/us-central1/sslPolicies/legacy"}
            ]},
            "regions/europe-west1": {"warning": {"code": "NO_RESULTS_ON_PAGE"}}
          }
        });
        let https = serde_json::json!({
          "items": {
            "global": {"targetHttpsProxies": [
              {"name": "web-https", "sslPolicy": "https://compute.googleapis.com/compute/v1/projects/p1/global/sslPolicies/modern-pq",
               "sslCertificates": ["https://www.googleapis.com/compute/v1/projects/p1/global/sslCertificates/web-cert"],
               "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/global/targetHttpsProxies/web-https"},
              {"name": "no-policy",
               "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/global/targetHttpsProxies/no-policy"}
            ]},
            "regions/us-central1": {"targetHttpsProxies": [
              {"name": "internal", "sslPolicy": "https://www.googleapis.com/compute/v1/projects/p1/regions/us-central1/sslPolicies/legacy",
               "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/regions/us-central1/targetHttpsProxies/internal"}
            ]}
          }
        });
        let ssl = serde_json::json!({
          "items": [
            {"name": "tcp-tls", "sslPolicy": "https://www.googleapis.com/compute/v1/projects/p1/global/sslPolicies/unreadable",
             "selfLink": "https://www.googleapis.com/compute/v1/projects/p1/global/targetSslProxies/tcp-tls"}
          ]
        });
        let policies = gcp_items(&pol, "sslPolicies");
        let hp = gcp_items(&https, "targetHttpsProxies");
        let sp = gcp_items(&ssl, "targetSslProxies");
        assert_eq!((policies.len(), hp.len(), sp.len()), (2, 3, 1));

        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 2).unwrap();
        let rows = gcp_lb_rows(
            &policies,
            &hp,
            &sp,
            "p1",
            &cfg("gcp", vec![], vec![]),
            today,
        );
        let by_id = |id: &str| {
            rows.iter()
                .find(|r| r.id == id)
                .unwrap_or_else(|| panic!("no row {id}"))
        };
        assert_eq!(rows.len(), 6);

        let modern = by_id("gcp-sslpolicy-p1-global-modern-pq");
        assert_eq!(modern.kind, "ssl_policy");
        assert_eq!(modern.pqc_status, "hybrid");
        assert!(has(modern, "attached-proxies:1"));
        let legacy = by_id("gcp-sslpolicy-p1-us-central1-legacy");
        assert_eq!(legacy.pqc_status, "classical_weak");

        let web = by_id("gcp-lb-p1-global-web-https");
        assert_eq!(web.kind, "load_balancer_proxy");
        assert_eq!(web.pqc_status, "hybrid");
        assert_eq!(web.tls_version.as_deref(), Some("TLS1.2"));
        assert!(has(web, "ssl-policy:modern-pq"));
        assert!(has(web, "cert:web-cert"));
        assert_eq!(
            web.address,
            "projects/p1/global/targetHttpsProxies/web-https"
        );

        let dflt = by_id("gcp-lb-p1-global-no-policy");
        assert_eq!(dflt.pqc_status, "classical_weak");
        assert!(has(dflt, "ssl-policy:google-default"));
        assert!(has(dflt, "profile:COMPATIBLE"));

        assert_eq!(
            by_id("gcp-lb-p1-us-central1-internal").pqc_status,
            "classical_weak"
        );
        let tcp = by_id("gcp-lb-p1-global-tcp-tls");
        assert_eq!(
            tcp.pqc_status, "unknown",
            "unreadable policy is not guessed"
        );
        assert!(has(tcp, "proxy-type:ssl"));
    }

    #[test]
    fn gcp_projects_come_from_tags_and_paths() {
        let c = cfg(
            "gcp",
            vec!["project:alpha", "env:prod"],
            vec![
                "projects/beta/locations/global/keyRings/kr",
                "projects/alpha/locations/us/keyRings/other",
                "projects/gamma",
            ],
        );
        assert_eq!(gcp_projects(&c), vec!["alpha", "beta", "gamma"]);
    }

    fn azure_conn() -> ConnectorConfig {
        ConnectorConfig {
            name: "az".into(),
            connector_type: "azure".into(),
            environment: "prod".into(),
            endpoints: vec!["https://kv-test.vault.azure.net".into()],
            tags: vec![],
        }
    }

    #[test]
    fn keyvault_keys_report_type_size_and_curve() {
        use base64::Engine as _;
        // A 2048-bit modulus (top bit set) and a 2047-bit one.
        let mut n = vec![0x80u8];
        n.extend([0x11u8; 255]);
        let n2048 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n);
        n[0] = 0x40;
        let n2047 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&n);
        let kid = "https://kv-test.vault.azure.net/keys/app-rsa";
        let rsa = serde_json::json!({"key": {"kid": format!("{kid}/0011"), "kty": "RSA-HSM", "n": n2048, "e": "AQAB"}});
        let row = azure_key_row(
            kid,
            &serde_json::json!({"kid": kid}),
            Some(&rsa),
            &azure_conn(),
        );
        assert_eq!(row.id, "azure-kv-app-rsa");
        assert_eq!(row.pqc_status, PqcStatus::ClassicalSecure.to_string());
        for t in [
            "kty:RSA-HSM",
            "protection:hsm",
            "key_bits:2048",
            "spec:RSA_2048",
        ] {
            assert!(row.tags.iter().any(|x| x == t), "{t}: {:?}", row.tags);
        }
        let rsa = serde_json::json!({"key": {"kty": "RSA", "n": n2047}});
        let row = azure_key_row(kid, &serde_json::json!({}), Some(&rsa), &azure_conn());
        assert!(row.tags.iter().any(|x| x == "key_bits:2047"));

        let ec = serde_json::json!({"key": {"kty": "EC", "crv": "P-384"}, "managed": true});
        let row = azure_key_row(
            "https://kv-test.vault.azure.net/keys/tls-cert",
            &serde_json::json!({}),
            Some(&ec),
            &azure_conn(),
        );
        for t in [
            "curve:P-384",
            "key_bits:384",
            "managed:certificate",
            "spec:EC_P-384",
        ] {
            assert!(row.tags.iter().any(|x| x == t), "{t}: {:?}", row.tags);
        }
        let oct = serde_json::json!({"key": {"kty": "oct-HSM"}});
        let row = azure_key_row(kid, &serde_json::json!({}), Some(&oct), &azure_conn());
        assert_eq!(row.pqc_status, PqcStatus::PqcReady.to_string());

        // Unreadable key: said so, never guessed.
        let row = azure_key_row(kid, &serde_json::json!({}), None, &azure_conn());
        assert_eq!(row.pqc_status, PqcStatus::Unknown.to_string());
        assert!(row.tags.iter().any(|x| x == "key-read:unavailable"));
    }

    #[test]
    fn keyvault_certificates_are_classified_from_cer() {
        let body: serde_json::Value =
            serde_json::from_str(include_str!("../testdata/azure/keyvault-certificate.json"))
                .unwrap();
        let id = "https://kv-test.vault.azure.net/certificates/api-cert";
        let rows = azure_certificate_rows(id, Some(&body), &azure_conn());
        assert!(!rows.is_empty());
        assert_eq!(rows[0].kind, "certificate");
        assert_eq!(rows[0].address, id);
        assert!(rows[0].tags.iter().any(|t| t.starts_with("key:")));
        assert!(rows[0].tags.iter().any(|t| t.starts_with("algo:")));
        assert_ne!(rows[0].pqc_status, PqcStatus::Unknown.to_string());

        let rows = azure_certificate_rows(id, None, &azure_conn());
        assert_eq!(rows.len(), 1);
        assert!(rows[0]
            .tags
            .iter()
            .any(|t| t == "key-algorithm:unavailable"));
    }

    #[test]
    fn keyvault_paging_stays_in_the_vault() {
        let v = "https://kv-test.vault.azure.net";
        assert!(keyvault_same_vault(
            v,
            "https://kv-test.vault.azure.net/keys?$skiptoken=x"
        ));
        assert!(keyvault_same_vault(
            v,
            "https://KV-TEST.vault.azure.net/keys/a"
        ));
        assert!(!keyvault_same_vault(
            v,
            "https://kv-test.vault.azure.net.evil.example/keys"
        ));
        assert!(!keyvault_same_vault(
            v,
            "https://other.vault.azure.net/keys"
        ));
        assert!(!keyvault_same_vault(
            v,
            "http://kv-test.vault.azure.net/keys"
        ));
    }
}
