//! HashiCorp Vault PKI connector (`connector_type: vault_pki`).
//!
//! Inventories internal PKI held in Vault's PKI secrets engines:
//!
//! * **mounts** — every secrets engine of type `pki` (`GET /v1/sys/mounts`),
//!   or the mounts listed in a `mounts:` tag;
//! * **issuers** — `LIST /v1/<mount>/issuers` + `GET /v1/<mount>/issuer/<id>`:
//!   each CA certificate's key algorithm/size, signature algorithm and
//!   expiry (pre-1.11 Vault without multi-issuer support falls back to
//!   `GET /v1/<mount>/cert/ca`);
//! * **roles** — `LIST /v1/<mount>/roles` + `GET /v1/<mount>/roles/<name>`:
//!   the `key_type`/`key_bits` a role allows. A role pinned to `rsa`/`ec`
//!   can only mint classical certificates; `key_type: any` defers the
//!   choice to the CSR — a crypto-agility signal;
//! * **issued certificates** (opt-in `issued_certs` tag) —
//!   `LIST /v1/<mount>/certs` + `GET /v1/<mount>/cert/<serial>`, capped by
//!   `max_certs:N` (default 500 per mount).
//!
//! ```yaml
//! connectors:
//!   - name: vault
//!     connector_type: vault_pki
//!     environment: production
//!     endpoints: ["https://vault.internal:8200"]  # else $VAULT_ADDR
//!     tags:
//!       - "token_env:VAULT_TOKEN"   # env var holding the token (default VAULT_TOKEN)
//!       - "namespace:platform/pki"  # Vault Enterprise namespace (else $VAULT_NAMESPACE)
//!       - "ca_cert:/etc/quantawatch/vault-ca.pem"  # else $VAULT_CACERT, else system roots
//!       # - "insecure"              # dev only: skip TLS verification
//!       # - "mounts:pki,pki_int"    # skip sys/mounts discovery
//!       # - "issued_certs"          # also list issued certificates
//!       # - "max_certs:500"
//! ```
//!
//! Minimal policy: `read` on `sys/mounts` (optional when `mounts:` is set),
//! `list` on `<mount>/issuers`, `<mount>/roles`, `<mount>/certs`; `read` on
//! `<mount>/issuer/*`, `<mount>/roles/*`, `<mount>/cert/*`.
//!
//! Vault is an internal control plane, so (like the Kubernetes connector) it
//! keeps running in `air_gapped` deployments.

use qw_scanner::PqcStatus;
use qw_store::AssetRow;
use serde_json::Value;

use super::certs::{self, CertFacts};
use super::{carry_tags, has_flag, id_part, tag_num, tag_value};
use crate::config::ConnectorConfig;

pub const SOURCE: &str = "vault_pki";

/// Resolved connection settings.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultSettings {
    pub addr: String,
    pub token: String,
    pub namespace: Option<String>,
    pub mounts: Option<Vec<String>>,
    pub issued_certs: bool,
    pub max_certs: usize,
}

/// Read address/token/namespace from the connector + environment.
pub fn settings(c: &ConnectorConfig) -> Option<VaultSettings> {
    let addr = c
        .endpoints
        .first()
        .cloned()
        .or_else(|| std::env::var("VAULT_ADDR").ok())?;
    let token_env = tag_value(c, "token_env").unwrap_or("VAULT_TOKEN");
    let token = std::env::var(token_env).ok()?.trim().to_string();
    if token.is_empty() {
        return None;
    }
    let namespace = tag_value(c, "namespace")
        .map(str::to_string)
        .or_else(|| std::env::var("VAULT_NAMESPACE").ok())
        .filter(|n| !n.is_empty());
    let mounts = tag_value(c, "mounts").map(|m| {
        m.split(',')
            .map(|s| s.trim().trim_matches('/').to_string())
            .filter(|s| !s.is_empty())
            .collect()
    });
    Some(VaultSettings {
        addr: addr.trim_end_matches('/').to_string(),
        token,
        namespace,
        mounts,
        issued_certs: has_flag(c, "issued_certs"),
        max_certs: tag_num(c, "max_certs", 500usize),
    })
}

/// HTTP client honouring `ca_cert:` / `$VAULT_CACERT` / `insecure`.
fn client_for(c: &ConnectorConfig, shared: &reqwest::Client) -> reqwest::Client {
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(15));
    if has_flag(c, "insecure") || has_flag(c, "insecure_skip_tls_verify") {
        tracing::warn!(connector = %c.name, "vault_pki: TLS verification DISABLED (insecure tag)");
        return builder
            .danger_accept_invalid_certs(true)
            .build()
            .unwrap_or_else(|_| shared.clone());
    }
    let ca_path = tag_value(c, "ca_cert")
        .map(str::to_string)
        .or_else(|| std::env::var("VAULT_CACERT").ok());
    if let Some(path) = ca_path {
        match std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|pem| reqwest::Certificate::from_pem_bundle(&pem).map_err(|e| e.to_string()))
        {
            Ok(roots) => {
                let mut b = builder;
                for r in roots {
                    b = b.add_root_certificate(r);
                }
                if let Ok(cl) = b.build() {
                    return cl;
                }
            }
            Err(e) => {
                tracing::warn!(path, error = %e, "vault_pki: ca_cert unusable; using system roots")
            }
        }
    }
    shared.clone()
}

struct Vault<'a> {
    http: reqwest::Client,
    s: &'a VaultSettings,
}

impl Vault<'_> {
    async fn get(&self, path: &str) -> Result<Value, String> {
        let mut req = self
            .http
            .get(format!(
                "{}/v1/{}",
                self.s.addr,
                path.trim_start_matches('/')
            ))
            .header("X-Vault-Token", &self.s.token)
            .header("X-Vault-Request", "true");
        if let Some(ns) = &self.s.namespace {
            req = req.header("X-Vault-Namespace", ns);
        }
        let resp = req.send().await.map_err(|e| e.to_string())?;
        let status = resp.status();
        if !status.is_success() {
            return Err(format!("HTTP {}", status.as_u16()));
        }
        resp.json::<Value>().await.map_err(|e| e.to_string())
    }

    /// Vault LIST via `GET ?list=true` (identical semantics).
    async fn list(&self, path: &str) -> Result<Vec<String>, String> {
        let v = self.get(&format!("{path}?list=true")).await?;
        Ok(list_keys(&v))
    }
}

/// `data.keys` of a LIST response.
pub fn list_keys(v: &Value) -> Vec<String> {
    v["data"]["keys"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|k| k.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

/// PKI mounts from `GET /v1/sys/mounts` (handles both the `data`-wrapped and
/// legacy top-level shapes).
pub fn parse_pki_mounts(v: &Value) -> Vec<String> {
    let table = v["data"].as_object().or_else(|| v.as_object());
    let mut out: Vec<String> = table
        .map(|m| {
            m.iter()
                .filter(|(_, info)| info["type"].as_str() == Some("pki"))
                .map(|(path, _)| path.trim_matches('/').to_string())
                .collect()
        })
        .unwrap_or_default();
    out.sort();
    out.dedup();
    out
}

/// An issuer as read from `<mount>/issuer/<id>`.
#[derive(Debug, Clone, PartialEq)]
pub struct Issuer {
    pub id: String,
    pub name: String,
    pub cert: CertFacts,
    pub is_default: bool,
}

pub fn parse_issuer(id: &str, v: &Value, is_default: bool) -> Option<Issuer> {
    let d = &v["data"];
    let pem = d["certificate"].as_str()?;
    let cert = certs::parse_cert(pem.as_bytes())?;
    Some(Issuer {
        id: d["issuer_id"].as_str().unwrap_or(id).to_string(),
        name: d["issuer_name"].as_str().unwrap_or_default().to_string(),
        cert,
        is_default,
    })
}

/// A role's key constraints.
#[derive(Debug, Clone, PartialEq)]
pub struct Role {
    pub name: String,
    pub key_type: String,
    pub key_bits: u32,
    pub signature_bits: Option<u32>,
    pub max_ttl: Option<String>,
    pub issuer_ref: Option<String>,
    pub use_pss: bool,
    /// ML-DSA parameter set (Vault 2.x: `ml-dsa-44|65|87`), when relevant.
    pub parameter_set: Option<String>,
}

pub fn parse_role(name: &str, v: &Value) -> Role {
    let d = &v["data"];
    let key_type = d["key_type"].as_str().unwrap_or("rsa").to_ascii_lowercase();
    let mut key_bits = d["key_bits"].as_u64().unwrap_or(0) as u32;
    if key_bits == 0 {
        // Vault's defaults when key_bits is 0.
        key_bits = match key_type.as_str() {
            "rsa" => 2048,
            "ec" => 256,
            _ => 0,
        };
    }
    // 0 / "0s" mean "use the mount default" — not worth a tag.
    let ttl = |k: &str| match &d[k] {
        Value::Number(n) if n.as_u64() != Some(0) => Some(format!("{n}s")),
        Value::String(s) if !s.is_empty() && s != "0s" && s != "0" => Some(s.clone()),
        _ => None,
    };
    Role {
        name: name.to_string(),
        key_type,
        key_bits,
        signature_bits: d["signature_bits"]
            .as_u64()
            .filter(|b| *b > 0)
            .map(|b| b as u32),
        max_ttl: ttl("max_ttl"),
        issuer_ref: d["issuer_ref"].as_str().map(String::from),
        use_pss: d["use_pss"].as_bool().unwrap_or(false),
        parameter_set: d["parameter_set"]
            .as_str()
            .filter(|p| !p.is_empty() && *p != "n/a")
            .map(String::from),
    }
}

/// PQC status + agility label for a role.
pub fn classify_role(r: &Role) -> (PqcStatus, &'static str) {
    match r.key_type.as_str() {
        "any" => (PqcStatus::Unknown, "requester_chooses_key_type"),
        kt => {
            let bits = (r.key_bits > 0).then_some(r.key_bits);
            let st = certs::classify_key(kt, bits);
            let agility = match st {
                PqcStatus::PqcReady | PqcStatus::Hybrid => "pqc_key_type",
                PqcStatus::Unknown => "unknown_key_type",
                _ => "pinned_classical_key_type",
            };
            (st, agility)
        }
    }
}

fn cert_tags(c: &CertFacts, now: chrono::DateTime<chrono::Utc>) -> Vec<String> {
    let mut t = vec![
        format!("subject:{}", c.subject),
        format!("issuer:{}", c.issuer),
        format!("key:{}", c.key_label()),
        format!("sig:{}", c.sig_alg),
    ];
    if let Some(s) = &c.serial {
        t.push(format!("serial:{s}"));
    }
    if let Some(na) = c.not_after {
        t.push(format!("not_after:{}", na.to_rfc3339()));
    }
    if let Some(d) = certs::days_left(c.not_after, now) {
        t.push(format!("days_left:{d}"));
        if d < 0 {
            t.push("expired".into());
        } else if d < 90 {
            t.push("expiring".into());
        }
    }
    t
}

struct Ctx<'a> {
    c: &'a ConnectorConfig,
    s: &'a VaultSettings,
    now: chrono::DateTime<chrono::Utc>,
}

impl Ctx<'_> {
    fn id(&self, parts: &str) -> String {
        let host = self
            .s
            .addr
            .split("://")
            .nth(1)
            .unwrap_or(&self.s.addr)
            .to_string();
        let ns = self.s.namespace.as_deref().unwrap_or("root");
        format!("vault-pki-{}", id_part(&format!("{host}-{ns}-{parts}")))
    }
    fn address(&self, mount: &str, rest: &str) -> String {
        match &self.s.namespace {
            Some(ns) => format!("vault:{ns}/{mount}/{rest}"),
            None => format!("vault:{mount}/{rest}"),
        }
    }
    fn base_tags(&self, mount: &str) -> Vec<String> {
        let mut t = carry_tags(self.c);
        t.push(format!("vault_mount:{mount}"));
        if let Some(ns) = &self.s.namespace {
            t.push(format!("vault_namespace:{ns}"));
        }
        t
    }
    fn row(
        &self,
        id: String,
        kind: &str,
        address: String,
        tags: Vec<String>,
        st: PqcStatus,
    ) -> AssetRow {
        AssetRow {
            id,
            kind: kind.into(),
            address,
            environment: self.c.environment.clone(),
            tags,
            pqc_status: st.to_string(),
            tls_version: None,
            last_scanned: Some(self.now),
            source: SOURCE.into(),
        }
    }

    fn issuer_row(&self, mount: &str, i: &Issuer) -> AssetRow {
        let mut tags = self.base_tags(mount);
        tags.push(format!("issuer_id:{}", i.id));
        if !i.name.is_empty() {
            tags.push(format!("issuer_name:{}", i.name));
        }
        tags.push(
            if i.cert.subject == i.cert.issuer {
                "ca:root"
            } else {
                "ca:intermediate"
            }
            .into(),
        );
        if i.is_default {
            tags.push("default_issuer".into());
        }
        tags.extend(cert_tags(&i.cert, self.now));
        let label = if i.name.is_empty() { &i.id } else { &i.name };
        self.row(
            self.id(&format!("{mount}-issuer-{}", i.id)),
            "pki_issuer",
            self.address(mount, &format!("issuer/{label}")),
            tags,
            i.cert.pqc_status(),
        )
    }

    fn role_row(&self, mount: &str, r: &Role) -> AssetRow {
        let (st, agility) = classify_role(r);
        let mut tags = self.base_tags(mount);
        tags.push(format!("allowed_key_type:{}", r.key_type));
        if r.key_bits > 0 {
            tags.push(format!("allowed_key_bits:{}", r.key_bits));
        }
        if let Some(b) = r.signature_bits {
            tags.push(format!("signature_bits:{b}"));
        }
        if let Some(t) = &r.max_ttl {
            tags.push(format!("max_ttl:{t}"));
        }
        if let Some(i) = &r.issuer_ref {
            tags.push(format!("issuer_ref:{i}"));
        }
        if let Some(p) = &r.parameter_set {
            tags.push(format!("allowed_parameter_set:{p}"));
        }
        if r.use_pss {
            tags.push("use_pss".into());
        }
        tags.push(format!("agility:{agility}"));
        self.row(
            self.id(&format!("{mount}-role-{}", r.name)),
            "pki_role",
            self.address(mount, &format!("roles/{}", r.name)),
            tags,
            st,
        )
    }

    fn cert_row(&self, mount: &str, serial: &str, c: &CertFacts, revoked: bool) -> AssetRow {
        let mut tags = self.base_tags(mount);
        tags.extend(cert_tags(c, self.now));
        if revoked {
            tags.push("revoked".into());
        }
        self.row(
            self.id(&format!("{mount}-cert-{serial}")),
            "pki_certificate",
            self.address(mount, &format!("cert/{serial}")),
            tags,
            c.pqc_status(),
        )
    }
}

/// Discover the Vault PKI inventory. Never fails: errors are logged and the
/// rest of the inventory is still returned.
pub async fn discover(shared: &reqwest::Client, c: &ConnectorConfig) -> Vec<AssetRow> {
    let Some(s) = settings(c) else {
        tracing::warn!(connector = %c.name, "vault_pki: no address or token; skipping");
        return Vec::new();
    };
    let vault = Vault {
        http: client_for(c, shared),
        s: &s,
    };
    let ctx = Ctx {
        c,
        s: &s,
        now: chrono::Utc::now(),
    };
    let mounts = match &s.mounts {
        Some(m) => m.clone(),
        None => match vault.get("sys/mounts").await {
            Ok(v) => parse_pki_mounts(&v),
            Err(e) => {
                tracing::warn!(connector = %c.name, error = %e, "vault_pki: cannot list mounts (set a mounts: tag); trying 'pki'");
                vec!["pki".to_string()]
            }
        },
    };

    let mut out = Vec::new();
    for mount in &mounts {
        let mut mount_status = PqcStatus::Unknown;
        let mut n_issuers = 0usize;
        let mut n_roles = 0usize;

        // Issuers (CA certificates).
        let default_id = vault
            .get(&format!("{mount}/config/issuers"))
            .await
            .ok()
            .and_then(|v| v["data"]["default"].as_str().map(String::from));
        match vault.list(&format!("{mount}/issuers")).await {
            Ok(ids) => {
                for id in ids {
                    match vault.get(&format!("{mount}/issuer/{id}")).await {
                        Ok(v) => {
                            let is_default = default_id.as_deref() == Some(id.as_str());
                            if let Some(i) = parse_issuer(&id, &v, is_default) {
                                mount_status = certs::worst(mount_status, i.cert.pqc_status());
                                n_issuers += 1;
                                out.push(ctx.issuer_row(mount, &i));
                            }
                        }
                        Err(e) => {
                            tracing::warn!(mount, issuer = %id, error = %e, "vault_pki: issuer read failed")
                        }
                    }
                }
            }
            Err(e) => {
                // Pre-1.11 Vault: a single CA per mount.
                tracing::debug!(mount, error = %e, "vault_pki: issuers list failed; trying cert/ca");
                if let Ok(v) = vault.get(&format!("{mount}/cert/ca")).await {
                    if let Some(i) = parse_issuer("default", &v, true) {
                        mount_status = certs::worst(mount_status, i.cert.pqc_status());
                        n_issuers += 1;
                        out.push(ctx.issuer_row(mount, &i));
                    }
                }
            }
        }

        // Roles (allowed key types).
        match vault.list(&format!("{mount}/roles")).await {
            Ok(names) => {
                for name in names {
                    match vault.get(&format!("{mount}/roles/{name}")).await {
                        Ok(v) => {
                            n_roles += 1;
                            out.push(ctx.role_row(mount, &parse_role(&name, &v)));
                        }
                        Err(e) => {
                            tracing::warn!(mount, role = %name, error = %e, "vault_pki: role read failed")
                        }
                    }
                }
            }
            Err(e) => tracing::debug!(mount, error = %e, "vault_pki: no roles listed"),
        }

        // Issued certificates (opt-in; can be large).
        if s.issued_certs {
            match vault.list(&format!("{mount}/certs")).await {
                Ok(serials) => {
                    let total = serials.len();
                    for serial in serials.into_iter().take(s.max_certs) {
                        if let Ok(v) = vault.get(&format!("{mount}/cert/{serial}")).await {
                            let d = &v["data"];
                            let revoked = d["revocation_time"].as_i64().unwrap_or(0) > 0;
                            if let Some(f) = d["certificate"]
                                .as_str()
                                .and_then(|p| certs::parse_cert(p.as_bytes()))
                            {
                                out.push(ctx.cert_row(mount, &serial, &f, revoked));
                            }
                        }
                    }
                    if total > s.max_certs {
                        tracing::info!(
                            mount,
                            total,
                            cap = s.max_certs,
                            "vault_pki: issued-cert listing capped"
                        );
                    }
                }
                Err(e) => tracing::warn!(mount, error = %e, "vault_pki: cannot list issued certs"),
            }
        }

        let mut tags = ctx.base_tags(mount);
        tags.push(format!("issuers:{n_issuers}"));
        tags.push(format!("roles:{n_roles}"));
        out.push(ctx.row(
            ctx.id(&format!("{mount}-mount")),
            "pki_mount",
            ctx.address(mount, ""),
            tags,
            mount_status,
        ));
    }
    tracing::info!(connector = %c.name, mounts = mounts.len(), discovered = out.len(), "Vault PKI connector");
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn conn(endpoint: &str, tags: &[&str]) -> ConnectorConfig {
        ConnectorConfig {
            name: "vault".into(),
            connector_type: "vault_pki".into(),
            environment: "prod".into(),
            endpoints: vec![endpoint.into()],
            tags: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn parses_sys_mounts() {
        // Shape returned by Vault 1.15+ (data-wrapped, with top-level copies).
        let v = json!({
            "pki/": {"type": "pki", "description": ""},
            "data": {
                "pki/": {"type": "pki", "accessor": "pki_1", "options": null},
                "pki_int/": {"type": "pki", "accessor": "pki_2"},
                "secret/": {"type": "kv", "options": {"version": "2"}},
                "sys/": {"type": "system"}
            }
        });
        assert_eq!(parse_pki_mounts(&v), vec!["pki", "pki_int"]);
        assert!(parse_pki_mounts(&json!({})).is_empty());
    }

    #[test]
    fn parses_issuer_and_role() {
        let v = json!({"data": {
            "issuer_id": "0f5b1c39-5b1e-2a6e-8d6a-3a2c7d1e9b10",
            "issuer_name": "root-2026",
            "certificate": certs::tests::RSA_CA_PEM,
            "ca_chain": [certs::tests::RSA_CA_PEM],
            "key_id": "k1",
            "leaf_not_after_behavior": "err",
            "usage": "read-only,issuing-certificates,crl-signing,ocsp-signing"
        }});
        let i = parse_issuer("x", &v, true).unwrap();
        assert_eq!(i.name, "root-2026");
        assert_eq!(i.cert.key_label(), "RSA-2048");
        assert_eq!(i.cert.pqc_status(), PqcStatus::ClassicalSecure);
        assert!(parse_issuer("x", &json!({"data": {}}), false).is_none());

        let r = parse_role(
            "web",
            &json!({"data": {"key_type": "ec", "key_bits": 0, "signature_bits": 256,
                              "max_ttl": 2592000, "issuer_ref": "default", "use_pss": false}}),
        );
        assert_eq!(r.key_bits, 256, "Vault default for ec");
        assert_eq!(r.max_ttl.as_deref(), Some("2592000s"));
        assert_eq!(
            classify_role(&r),
            (PqcStatus::ClassicalSecure, "pinned_classical_key_type")
        );

        let weak = parse_role(
            "old",
            &json!({"data": {"key_type": "rsa", "key_bits": 1024}}),
        );
        assert_eq!(classify_role(&weak).0, PqcStatus::ClassicalWeak);
        let any = parse_role("byo", &json!({"data": {"key_type": "any"}}));
        assert_eq!(
            classify_role(&any),
            (PqcStatus::Unknown, "requester_chooses_key_type")
        );
        let pq = parse_role(
            "pq",
            &json!({"data": {"key_type": "ml-dsa", "key_bits": 65}}),
        );
        assert_eq!(classify_role(&pq).0, PqcStatus::PqcReady);
    }

    #[test]
    fn settings_from_tags_and_env() {
        std::env::set_var("QW_TEST_VAULT_TOKEN", " s.abc \n");
        let c = conn(
            "https://vault.internal:8200/",
            &[
                "token_env:QW_TEST_VAULT_TOKEN",
                "namespace:team-a",
                "mounts:pki/, pki_int",
                "issued_certs",
                "max_certs:5",
            ],
        );
        let s = settings(&c).unwrap();
        assert_eq!(s.addr, "https://vault.internal:8200");
        assert_eq!(s.token, "s.abc");
        assert_eq!(s.namespace.as_deref(), Some("team-a"));
        assert_eq!(
            s.mounts,
            Some(vec!["pki".to_string(), "pki_int".to_string()])
        );
        assert!(s.issued_certs);
        assert_eq!(s.max_certs, 5);
        std::env::remove_var("QW_TEST_VAULT_TOKEN");
        let c = conn("https://v", &["token_env:QW_TEST_VAULT_TOKEN_MISSING"]);
        assert!(settings(&c).is_none(), "no token -> skip");
    }

    /// End-to-end against a mock Vault (plain HTTP) serving real-shaped JSON.
    #[tokio::test]
    async fn discovers_from_a_mock_vault() {
        use axum::{extract::Path, http::HeaderMap, routing::get, Json, Router};

        async fn handler(Path(rest): Path<String>, headers: HeaderMap) -> axum::response::Response {
            use axum::response::IntoResponse;
            if headers.get("x-vault-token").and_then(|v| v.to_str().ok()) != Some("root") {
                return (axum::http::StatusCode::FORBIDDEN, "denied").into_response();
            }
            assert_eq!(
                headers
                    .get("x-vault-namespace")
                    .and_then(|v| v.to_str().ok()),
                Some("ns1")
            );
            let body = match rest.as_str() {
                "sys/mounts" => json!({"data": {"pki/": {"type": "pki"}, "kv/": {"type": "kv"}}}),
                "pki/config/issuers" => json!({"data": {"default": "iss-1"}}),
                "pki/issuers" => {
                    json!({"data": {"keys": ["iss-1"], "key_info": {"iss-1": {"issuer_name": "root", "is_default": true}}}})
                }
                "pki/issuer/iss-1" => {
                    json!({"data": {"issuer_id": "iss-1", "issuer_name": "root", "certificate": certs::tests::RSA_CA_PEM}})
                }
                "pki/roles" => json!({"data": {"keys": ["web", "byo"]}}),
                "pki/roles/web" => json!({"data": {"key_type": "rsa", "key_bits": 2048}}),
                "pki/roles/byo" => json!({"data": {"key_type": "any"}}),
                "pki/certs" => json!({"data": {"keys": ["1a:2b", "3c:4d"]}}),
                "pki/cert/1a:2b" => {
                    json!({"data": {"certificate": certs::tests::RSA_CA_PEM, "revocation_time": 0}})
                }
                "pki/cert/3c:4d" => {
                    json!({"data": {"certificate": certs::tests::RSA_CA_PEM, "revocation_time": 1733140800}})
                }
                _ => return (axum::http::StatusCode::NOT_FOUND, "{\"errors\":[]}").into_response(),
            };
            Json(body).into_response()
        }

        let app = Router::new().route("/v1/{*rest}", get(handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        std::env::set_var("QW_TEST_VAULT_TOKEN_E2E", "root");
        let c = conn(
            &format!("http://{addr}"),
            &[
                "token_env:QW_TEST_VAULT_TOKEN_E2E",
                "namespace:ns1",
                "issued_certs",
                "team:pki",
            ],
        );
        let rows = discover(&reqwest::Client::new(), &c).await;
        std::env::remove_var("QW_TEST_VAULT_TOKEN_E2E");

        let kinds: Vec<&str> = rows.iter().map(|r| r.kind.as_str()).collect();
        assert_eq!(
            kinds,
            vec![
                "pki_issuer",
                "pki_role",
                "pki_role",
                "pki_certificate",
                "pki_certificate",
                "pki_mount"
            ]
        );
        let issuer = &rows[0];
        assert_eq!(issuer.pqc_status, "classical_secure");
        assert_eq!(issuer.address, "vault:ns1/pki/issuer/root");
        assert!(issuer.tags.contains(&"default_issuer".to_string()));
        assert!(issuer.tags.contains(&"ca:root".to_string()));
        assert!(issuer.tags.contains(&"key:RSA-2048".to_string()));
        assert!(issuer.tags.contains(&"team:pki".to_string()));
        assert!(!issuer.tags.iter().any(|t| t.starts_with("token_env")));
        assert!(rows[2]
            .tags
            .contains(&"agility:requester_chooses_key_type".to_string()));
        assert!(rows[4].tags.contains(&"revoked".to_string()));
        assert_eq!(rows[5].pqc_status, "classical_secure");
        assert!(rows.iter().all(|r| r.source == SOURCE));
    }

    /// Against a real Vault (e.g. `docker run hashicorp/vault server -dev`):
    /// `QW_VAULT_LIVE_ADDR=http://127.0.0.1:8200 QW_VAULT_LIVE_TOKEN=root
    /// cargo test -p qw-gateway live_vault -- --ignored --nocapture`.
    #[tokio::test]
    #[ignore = "needs a live Vault (QW_VAULT_LIVE_ADDR / QW_VAULT_LIVE_TOKEN)"]
    async fn live_vault() {
        let addr = std::env::var("QW_VAULT_LIVE_ADDR").expect("QW_VAULT_LIVE_ADDR");
        let c = conn(&addr, &["token_env:QW_VAULT_LIVE_TOKEN", "issued_certs"]);
        let rows = discover(&reqwest::Client::new(), &c).await;
        for r in &rows {
            println!(
                "{:<16} {:<18} {:<40} {:?}",
                r.kind, r.pqc_status, r.address, r.tags
            );
        }
        assert!(rows.iter().any(|r| r.kind == "pki_issuer"));
        assert!(rows.iter().any(|r| r.kind == "pki_role"));
    }
}
