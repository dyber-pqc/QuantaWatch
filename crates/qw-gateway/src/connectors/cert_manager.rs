//! cert-manager discovery: `Certificate`, `Issuer` and `ClusterIssuer`
//! resources (`cert-manager.io/v1`), read through the Kubernetes connector's
//! API client, CA trust and credentials.
//!
//! Runs automatically as part of every `kubernetes` connector (opt out with a
//! `no_cert_manager` tag; a cluster without the CRDs answers 404 and yields
//! nothing), or standalone as `connector_type: cert_manager` with the same
//! endpoint/tags as the Kubernetes connector (`token_env:`, `ca_cert:`,
//! `insecure`), plus an optional `k8s_namespace:<ns>` scope.
//!
//! What is classified:
//! * a **Certificate**'s `spec.privateKey.algorithm`/`size` (defaults: RSA,
//!   2048; ECDSA 256) on the PQC scale; `rotationPolicy` (`Always` re-keys at
//!   every renewal so an algorithm change actually lands — the default since
//!   cert-manager v1.18; `Never` reuses the old key), `duration`,
//!   `renewBefore`, `status.notAfter`/`renewalTime` and readiness are tagged;
//! * an **Issuer/ClusterIssuer**'s type (ACME, CA, SelfSigned, Vault, Venafi
//!   or external) and readiness; its PQC status is the worst status of the
//!   Certificates that reference it.
//!
//! Required RBAC: `get`/`list` on `certificates`, `issuers` and
//! `clusterissuers` in the `cert-manager.io` API group.

use std::collections::HashMap;

use qw_scanner::PqcStatus;
use qw_store::AssetRow;
use serde_json::Value;

use super::certs;
use super::{carry_tags, has_flag, id_part, tag_value};
use crate::config::ConnectorConfig;

pub const SOURCE: &str = "kubernetes";

/// A cert-manager `Certificate`.
#[derive(Debug, Clone, PartialEq)]
pub struct CmCertificate {
    pub namespace: String,
    pub name: String,
    pub secret_name: Option<String>,
    pub dns_names: Vec<String>,
    pub common_name: Option<String>,
    pub key_algorithm: String,
    pub key_size: Option<u32>,
    /// `Always` | `Never`; None = unspecified (cluster default).
    pub rotation_policy: Option<String>,
    pub duration: Option<String>,
    pub renew_before: Option<String>,
    pub issuer_kind: String,
    pub issuer_name: String,
    pub issuer_group: String,
    pub not_after: Option<chrono::DateTime<chrono::Utc>>,
    pub renewal_time: Option<String>,
    pub ready: Option<bool>,
    pub is_ca: bool,
}

impl CmCertificate {
    pub fn pqc_status(&self) -> PqcStatus {
        certs::classify_key(&self.key_algorithm, self.key_size)
    }
    /// Key of the issuer this certificate references (matches [`CmIssuer::key`]).
    pub fn issuer_key(&self) -> String {
        if self.issuer_kind == "ClusterIssuer" {
            format!("ClusterIssuer//{}", self.issuer_name)
        } else {
            format!("Issuer/{}/{}", self.namespace, self.issuer_name)
        }
    }
}

fn ready_of(item: &Value) -> Option<bool> {
    item["status"]["conditions"]
        .as_array()?
        .iter()
        .find(|c| c["type"].as_str() == Some("Ready"))
        .and_then(|c| c["status"].as_str())
        .map(|s| s == "True")
}

/// Parse a `CertificateList`.
pub fn parse_certificates(list: &Value) -> Vec<CmCertificate> {
    let mut out = Vec::new();
    for item in list["items"].as_array().into_iter().flatten() {
        let spec = &item["spec"];
        let pk = &spec["privateKey"];
        let algorithm = pk["algorithm"].as_str().unwrap_or("RSA").to_string();
        let size = pk["size"].as_u64().map(|s| s as u32).or(
            match algorithm.to_ascii_uppercase().as_str() {
                "RSA" => Some(2048),
                "ECDSA" => Some(256),
                _ => None,
            },
        );
        let ir = &spec["issuerRef"];
        out.push(CmCertificate {
            namespace: item["metadata"]["namespace"]
                .as_str()
                .unwrap_or("default")
                .to_string(),
            name: item["metadata"]["name"]
                .as_str()
                .unwrap_or("certificate")
                .to_string(),
            secret_name: spec["secretName"].as_str().map(String::from),
            dns_names: spec["dnsNames"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|d| d.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default(),
            common_name: spec["commonName"].as_str().map(String::from),
            key_algorithm: algorithm,
            key_size: size,
            rotation_policy: pk["rotationPolicy"].as_str().map(String::from),
            duration: spec["duration"].as_str().map(String::from),
            renew_before: spec["renewBefore"].as_str().map(String::from),
            issuer_kind: ir["kind"].as_str().unwrap_or("Issuer").to_string(),
            issuer_name: ir["name"].as_str().unwrap_or_default().to_string(),
            issuer_group: ir["group"]
                .as_str()
                .unwrap_or("cert-manager.io")
                .to_string(),
            not_after: item["status"]["notAfter"]
                .as_str()
                .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
                .map(|t| t.with_timezone(&chrono::Utc)),
            renewal_time: item["status"]["renewalTime"].as_str().map(String::from),
            ready: ready_of(item),
            is_ca: spec["isCA"].as_bool().unwrap_or(false),
        });
    }
    out
}

/// A cert-manager `Issuer` / `ClusterIssuer`.
#[derive(Debug, Clone, PartialEq)]
pub struct CmIssuer {
    pub cluster: bool,
    pub namespace: String,
    pub name: String,
    /// acme | ca | selfSigned | vault | venafi | unknown
    pub issuer_type: String,
    pub details: Vec<String>,
    pub ready: Option<bool>,
}

impl CmIssuer {
    pub fn key(&self) -> String {
        if self.cluster {
            format!("ClusterIssuer//{}", self.name)
        } else {
            format!("Issuer/{}/{}", self.namespace, self.name)
        }
    }
}

/// Parse an `IssuerList` / `ClusterIssuerList`.
pub fn parse_issuers(list: &Value, cluster: bool) -> Vec<CmIssuer> {
    let mut out = Vec::new();
    for item in list["items"].as_array().into_iter().flatten() {
        let spec = &item["spec"];
        let mut details = Vec::new();
        let issuer_type = if let Some(acme) = spec.get("acme") {
            if let Some(s) = acme["server"].as_str() {
                details.push(format!("acme_server:{s}"));
            }
            "acme"
        } else if let Some(ca) = spec.get("ca") {
            if let Some(s) = ca["secretName"].as_str() {
                details.push(format!("ca_secret:{s}"));
            }
            "ca"
        } else if spec.get("selfSigned").is_some() {
            "selfSigned"
        } else if let Some(v) = spec.get("vault") {
            if let Some(s) = v["server"].as_str() {
                details.push(format!("vault_server:{s}"));
            }
            if let Some(p) = v["path"].as_str() {
                details.push(format!("vault_path:{p}"));
            }
            "vault"
        } else if spec.get("venafi").is_some() {
            "venafi"
        } else {
            "unknown"
        };
        out.push(CmIssuer {
            cluster,
            namespace: item["metadata"]["namespace"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            name: item["metadata"]["name"]
                .as_str()
                .unwrap_or("issuer")
                .to_string(),
            issuer_type: issuer_type.into(),
            details,
            ready: ready_of(item),
        });
    }
    out
}

/// Build inventory rows: one per Certificate and one per Issuer/ClusterIssuer
/// (issuer status = worst of the certificates it signs).
pub fn to_rows(
    c: &ConnectorConfig,
    certs_: &[CmCertificate],
    issuers: &[CmIssuer],
    now: chrono::DateTime<chrono::Utc>,
) -> Vec<AssetRow> {
    let base = carry_tags(c);
    let mut out = Vec::new();
    let mut by_issuer: HashMap<String, (PqcStatus, usize)> = HashMap::new();

    for ct in certs_ {
        let st = ct.pqc_status();
        let e = by_issuer
            .entry(ct.issuer_key())
            .or_insert((PqcStatus::Unknown, 0));
        e.0 = certs::worst(e.0, st);
        e.1 += 1;

        let mut tags = base.clone();
        tags.push("cert-manager".into());
        tags.push(format!("key_algorithm:{}", ct.key_algorithm));
        if let Some(s) = ct.key_size {
            tags.push(format!("key_size:{s}"));
        }
        tags.push(format!(
            "rotation_policy:{}",
            ct.rotation_policy.as_deref().unwrap_or("default")
        ));
        tags.push(format!(
            "agility:{}",
            match ct.rotation_policy.as_deref() {
                Some("Never") => "key_reused_on_renewal",
                Some("Always") => "rekeyed_on_renewal",
                _ => "rotation_default",
            }
        ));
        tags.push(format!("issuer:{}/{}", ct.issuer_kind, ct.issuer_name));
        if ct.issuer_group != "cert-manager.io" {
            tags.push(format!("external_issuer:{}", ct.issuer_group));
        }
        if let Some(s) = &ct.secret_name {
            // Matches the Kubernetes connector's `secret:<ns>/<name>` tag.
            tags.push(format!("secret:{}/{s}", ct.namespace));
        }
        if let Some(cn) = &ct.common_name {
            tags.push(format!("cn:{cn}"));
        }
        for d in ct.dns_names.iter().take(20) {
            tags.push(format!("dns:{d}"));
        }
        if let Some(d) = &ct.duration {
            tags.push(format!("duration:{d}"));
        }
        if let Some(r) = &ct.renew_before {
            tags.push(format!("renew_before:{r}"));
        }
        if let Some(na) = ct.not_after {
            tags.push(format!("not_after:{}", na.to_rfc3339()));
            let days = (na - now).num_days();
            tags.push(format!("days_left:{days}"));
            if days < 0 {
                tags.push("expired".into());
            }
        }
        if let Some(r) = &ct.renewal_time {
            tags.push(format!("renewal_time:{r}"));
        }
        if let Some(r) = ct.ready {
            tags.push(format!("ready:{r}"));
        }
        if ct.is_ca {
            tags.push("is_ca".into());
        }
        out.push(AssetRow {
            id: format!(
                "k8s-cm-cert-{}",
                id_part(&format!("{}-{}", ct.namespace, ct.name))
            ),
            kind: "cert_manager_certificate".into(),
            address: format!("{}/{}", ct.namespace, ct.name),
            environment: c.environment.clone(),
            tags,
            pqc_status: st.to_string(),
            tls_version: None,
            last_scanned: Some(now),
            source: SOURCE.into(),
        });
    }

    for is in issuers {
        let (st, n) = by_issuer
            .get(&is.key())
            .copied()
            .unwrap_or((PqcStatus::Unknown, 0));
        let mut tags = base.clone();
        tags.push("cert-manager".into());
        tags.push(format!("issuer_type:{}", is.issuer_type));
        tags.extend(is.details.iter().cloned());
        tags.push(format!("certificates:{n}"));
        if let Some(r) = is.ready {
            tags.push(format!("ready:{r}"));
        }
        let (id, address) = if is.cluster {
            (
                format!("k8s-cm-clusterissuer-{}", id_part(&is.name)),
                format!("cluster/{}", is.name),
            )
        } else {
            (
                format!(
                    "k8s-cm-issuer-{}",
                    id_part(&format!("{}-{}", is.namespace, is.name))
                ),
                format!("{}/{}", is.namespace, is.name),
            )
        };
        out.push(AssetRow {
            id,
            kind: if is.cluster {
                "cert_manager_clusterissuer".into()
            } else {
                "cert_manager_issuer".into()
            },
            address,
            environment: c.environment.clone(),
            tags,
            pqc_status: st.to_string(),
            tls_version: None,
            last_scanned: Some(now),
            source: SOURCE.into(),
        });
    }
    out
}

async fn get_list(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    path: &str,
) -> Result<Value, reqwest::StatusCode> {
    let resp = http
        .get(format!("{api}{path}"))
        .header("Authorization", format!("Bearer {token}"))
        .send()
        .await
        .map_err(|_| reqwest::StatusCode::BAD_GATEWAY)?;
    if !resp.status().is_success() {
        return Err(resp.status());
    }
    resp.json::<Value>()
        .await
        .map_err(|_| reqwest::StatusCode::UNPROCESSABLE_ENTITY)
}

/// Discover cert-manager resources with an already-built Kubernetes client.
pub async fn discover_with(
    http: &reqwest::Client,
    api: &str,
    token: &str,
    c: &ConnectorConfig,
) -> Vec<AssetRow> {
    let scope = match tag_value(c, "k8s_namespace") {
        Some(ns) => format!("/namespaces/{ns}"),
        None => String::new(),
    };
    let base = "/apis/cert-manager.io/v1";
    let certificates = match get_list(http, api, token, &format!("{base}{scope}/certificates"))
        .await
    {
        Ok(v) => parse_certificates(&v),
        Err(reqwest::StatusCode::NOT_FOUND) => {
            tracing::debug!(connector = %c.name, "cert-manager CRDs not installed");
            return Vec::new();
        }
        Err(s) => {
            tracing::warn!(connector = %c.name, status = %s, "cert-manager: cannot list certificates");
            Vec::new()
        }
    };
    let mut issuers = match get_list(http, api, token, &format!("{base}{scope}/issuers")).await {
        Ok(v) => parse_issuers(&v, false),
        Err(s) => {
            tracing::debug!(connector = %c.name, status = %s, "cert-manager: cannot list issuers");
            Vec::new()
        }
    };
    if let Ok(v) = get_list(http, api, token, &format!("{base}/clusterissuers")).await {
        issuers.extend(parse_issuers(&v, true));
    }
    let rows = to_rows(c, &certificates, &issuers, chrono::Utc::now());
    tracing::info!(connector = %c.name, discovered = rows.len(), "cert-manager discovery");
    rows
}

/// Should the `kubernetes` connector also run cert-manager discovery?
pub fn enabled_for_kubernetes(c: &ConnectorConfig) -> bool {
    !has_flag(c, "no_cert_manager")
}

/// `connector_type: cert_manager` — same credentials/TLS handling as the
/// Kubernetes connector.
pub async fn discover_standalone(shared: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let Some((api, token)) = crate::cloud::k8s_credentials(c) else {
        tracing::warn!(connector = %c.name, "cert_manager: no API server / token; skipping");
        return Vec::new();
    };
    let http = crate::cloud::build_k8s_client(&crate::cloud::k8s_tls_mode(c), shared);
    discover_with(&http, &api, &token, c).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn conn(tags: &[&str]) -> ConnectorConfig {
        ConnectorConfig {
            name: "cm".into(),
            connector_type: "cert_manager".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn certificate_list() -> Value {
        json!({
            "apiVersion": "cert-manager.io/v1",
            "kind": "CertificateList",
            "items": [
                {
                    "apiVersion": "cert-manager.io/v1",
                    "kind": "Certificate",
                    "metadata": {"name": "checkout-tls", "namespace": "shop"},
                    "spec": {
                        "secretName": "checkout-tls",
                        "dnsNames": ["checkout.example.com"],
                        "duration": "2160h0m0s",
                        "renewBefore": "360h0m0s",
                        "issuerRef": {"name": "letsencrypt-prod", "kind": "ClusterIssuer", "group": "cert-manager.io"},
                        "privateKey": {"algorithm": "ECDSA", "size": 384, "rotationPolicy": "Always"}
                    },
                    "status": {
                        "notAfter": "2027-03-01T00:00:00Z",
                        "renewalTime": "2027-02-14T00:00:00Z",
                        "conditions": [{"type": "Ready", "status": "True", "reason": "Ready"}]
                    }
                },
                {
                    "metadata": {"name": "legacy", "namespace": "shop"},
                    "spec": {
                        "secretName": "legacy-tls",
                        "commonName": "legacy.shop.svc",
                        "issuerRef": {"name": "shop-ca", "kind": "Issuer"},
                        "privateKey": {"rotationPolicy": "Never"}
                    },
                    "status": {"conditions": [{"type": "Ready", "status": "False"}]}
                },
                {
                    "metadata": {"name": "tiny", "namespace": "shop"},
                    "spec": {
                        "secretName": "tiny",
                        "issuerRef": {"name": "pca", "kind": "AWSPCAClusterIssuer", "group": "awspca.cert-manager.io"},
                        "privateKey": {"algorithm": "RSA", "size": 1024}
                    }
                }
            ]
        })
    }

    fn issuer_list() -> Value {
        json!({"items": [
            {"metadata": {"name": "shop-ca", "namespace": "shop"},
             "spec": {"ca": {"secretName": "shop-root"}},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "vault-issuer", "namespace": "shop"},
             "spec": {"vault": {"server": "https://vault.internal:8200", "path": "pki_int/sign/web",
                                "auth": {"kubernetes": {"role": "cm", "mountPath": "/v1/auth/kubernetes"}}}}}
        ]})
    }

    fn cluster_issuer_list() -> Value {
        json!({"items": [
            {"metadata": {"name": "letsencrypt-prod"},
             "spec": {"acme": {"server": "https://acme-v02.api.letsencrypt.org/directory",
                                "privateKeySecretRef": {"name": "le-account"}}},
             "status": {"conditions": [{"type": "Ready", "status": "True"}]}},
            {"metadata": {"name": "selfsigned"}, "spec": {"selfSigned": {}}}
        ]})
    }

    #[test]
    fn parses_certificates_with_defaults() {
        let certs_ = parse_certificates(&certificate_list());
        assert_eq!(certs_.len(), 3);
        let a = &certs_[0];
        assert_eq!(a.key_algorithm, "ECDSA");
        assert_eq!(a.key_size, Some(384));
        assert_eq!(a.issuer_key(), "ClusterIssuer//letsencrypt-prod");
        assert_eq!(a.ready, Some(true));
        assert_eq!(a.pqc_status(), PqcStatus::ClassicalSecure);
        // Unspecified algorithm -> cert-manager default RSA-2048.
        let b = &certs_[1];
        assert_eq!((b.key_algorithm.as_str(), b.key_size), ("RSA", Some(2048)));
        assert_eq!(b.rotation_policy.as_deref(), Some("Never"));
        assert_eq!(b.issuer_key(), "Issuer/shop/shop-ca");
        assert_eq!(certs_[2].pqc_status(), PqcStatus::ClassicalWeak);
    }

    #[test]
    fn parses_issuer_types() {
        let i = parse_issuers(&issuer_list(), false);
        assert_eq!(i[0].issuer_type, "ca");
        assert!(i[0].details.contains(&"ca_secret:shop-root".to_string()));
        assert_eq!(i[1].issuer_type, "vault");
        assert!(i[1]
            .details
            .contains(&"vault_path:pki_int/sign/web".to_string()));
        let ci = parse_issuers(&cluster_issuer_list(), true);
        assert_eq!(ci[0].issuer_type, "acme");
        assert_eq!(ci[1].issuer_type, "selfSigned");
        assert_eq!(ci[0].key(), "ClusterIssuer//letsencrypt-prod");
    }

    #[test]
    fn rows_link_certificates_and_issuers() {
        let mut issuers = parse_issuers(&issuer_list(), false);
        issuers.extend(parse_issuers(&cluster_issuer_list(), true));
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let rows = to_rows(
            &conn(&["team:shop", "token_env:X"]),
            &parse_certificates(&certificate_list()),
            &issuers,
            now,
        );
        assert_eq!(rows.len(), 7);
        let cert = rows
            .iter()
            .find(|r| r.id == "k8s-cm-cert-shop-checkout-tls")
            .unwrap();
        assert_eq!(cert.kind, "cert_manager_certificate");
        assert_eq!(cert.pqc_status, "classical_secure");
        for t in [
            "secret:shop/checkout-tls",
            "key_algorithm:ECDSA",
            "key_size:384",
            "agility:rekeyed_on_renewal",
            "issuer:ClusterIssuer/letsencrypt-prod",
            "ready:true",
            "days_left:89",
            "team:shop",
        ] {
            assert!(
                cert.tags.contains(&t.to_string()),
                "missing {t}: {:?}",
                cert.tags
            );
        }
        assert!(!cert.tags.iter().any(|t| t.starts_with("token_env")));
        let tiny = rows
            .iter()
            .find(|r| r.id == "k8s-cm-cert-shop-tiny")
            .unwrap();
        assert!(tiny
            .tags
            .contains(&"external_issuer:awspca.cert-manager.io".to_string()));
        assert_eq!(tiny.pqc_status, "classical_weak");

        let le = rows
            .iter()
            .find(|r| r.id == "k8s-cm-clusterissuer-letsencrypt-prod")
            .unwrap();
        assert_eq!(le.pqc_status, "classical_secure");
        assert!(le.tags.contains(&"certificates:1".to_string()));
        let ss = rows
            .iter()
            .find(|r| r.id == "k8s-cm-clusterissuer-selfsigned")
            .unwrap();
        assert_eq!(ss.pqc_status, "unknown", "no certificates reference it");
        let ca = rows
            .iter()
            .find(|r| r.id == "k8s-cm-issuer-shop-shop-ca")
            .unwrap();
        assert_eq!(ca.address, "shop/shop-ca");
        assert!(
            rows.iter().all(|r| !r.address.contains(':')),
            "never TLS-probed"
        );
    }

    #[tokio::test]
    async fn discovers_from_a_mock_apiserver() {
        use axum::{routing::get, Json, Router};
        let app = Router::new()
            .route(
                "/apis/cert-manager.io/v1/certificates",
                get(|| async { Json(certificate_list()) }),
            )
            .route(
                "/apis/cert-manager.io/v1/issuers",
                get(|| async { Json(issuer_list()) }),
            )
            .route(
                "/apis/cert-manager.io/v1/clusterissuers",
                get(|| async { Json(cluster_issuer_list()) }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        let http = reqwest::Client::new();
        let rows = discover_with(&http, &format!("http://{addr}"), "t", &conn(&[])).await;
        assert_eq!(rows.len(), 7);

        // Namespace-scoped path that the mock doesn't serve -> 404 -> nothing.
        let rows = discover_with(
            &http,
            &format!("http://{addr}"),
            "t",
            &conn(&["k8s_namespace:other"]),
        )
        .await;
        assert!(rows.is_empty());
    }
}
