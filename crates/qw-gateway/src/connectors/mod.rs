//! Discovery connectors that see crypto *without probing* and cover internal
//! PKI:
//!
//! * [`passive_tls`] — passive TLS observation from Zeek `ssl.log`/`x509.log`
//!   (JSON or TSV; the logged `curve` is the measured key-exchange group) and
//!   Suricata `eve.json` TLS events (group inferred), via an admin upload
//!   endpoint ([`passive_tls_api`]) or a file/directory-watch connector
//!   ([`log_watch`], `connector_type: passive_tls`).
//! * [`vault_pki`] — HashiCorp Vault PKI secrets engines: mounts, issuers (CA
//!   certificates), roles (allowed key types — an agility signal) and,
//!   optionally, issued certificates (`connector_type: vault_pki`).
//! * [`cert_manager`] — cert-manager `Certificate` / `Issuer` /
//!   `ClusterIssuer` resources, read through the Kubernetes connector's client
//!   and credentials (`connector_type: cert_manager`, and automatically as part
//!   of `kubernetes` discovery).
//!
//! * [`cmdb`] — business context (owner, application, business service,
//!   environment, criticality) from a CMDB: ServiceNow Table API or CSV/JSON
//!   exports (`connector_type: cmdb`, and the [`cmdb_api`] upload).
//!
//! All of these reach only local files or *internal* control planes, so —
//! like the Kubernetes connector — they keep running when `air_gapped` is set.
//!
//! The hooks into the shared asset pipeline are deliberately tiny:
//! `cloud::is_api_connector` consults [`handles`] (so these connectors are not
//! treated as plain TLS endpoint lists), and `assets::sync_assets` calls
//! [`sync`] for each configured connector.

pub mod cert_manager;
pub mod certs;
pub mod cmdb;
pub mod cmdb_api;
pub mod log_watch;
pub mod passive_tls;
pub mod passive_tls_api;
pub mod tls_params;
pub mod vault_pki;

use qw_scanner::ScanResult;
use qw_store::AssetRow;

use crate::config::ConnectorConfig;
use crate::state::AppState;

/// Connector types implemented in this module.
pub const CONNECTOR_TYPES: &[&str] = &["passive_tls", "vault_pki", "cert_manager", "cmdb"];

/// Is `connector_type` one of the connectors implemented here?
pub fn handles(connector_type: &str) -> bool {
    CONNECTOR_TYPES.contains(&connector_type)
}

/// What one connector run produced: inventory rows plus (for connectors that
/// observe live crypto parameters) scan results whose findings feed
/// compliance, the attack-path graph and the CBOM/posture engines.
#[derive(Debug, Default)]
pub struct ConnectorOutput {
    pub assets: Vec<AssetRow>,
    pub results: Vec<ScanResult>,
}

/// Run every connector implemented here for `tenant`. Findings are persisted
/// (tenant-scoped) here; the asset rows are returned for the caller's normal
/// upsert path. These connectors are local / internal, so they run regardless
/// of `air_gapped` (same treatment as the Kubernetes connector).
pub async fn sync(state: &AppState, tenant: &str) -> Vec<AssetRow> {
    let mut assets = Vec::new();
    for c in &state.config.connectors {
        if !handles(&c.connector_type) || !applies_to_tenant(c, tenant) {
            continue;
        }
        let out = run(state, tenant, c).await;
        for r in &out.results {
            let target = qw_scanner::ScanTarget {
                id: r.target_id.clone(),
                target_type: qw_scanner::TargetType::TlsEndpoint,
                address: format!("{}:{}", c.connector_type, c.name),
                metadata: Default::default(),
            };
            state.store.record_scan(tenant, r, &target);
        }
        assets.extend(out.assets);
    }
    assets
}

async fn run(state: &AppState, tenant: &str, c: &ConnectorConfig) -> ConnectorOutput {
    match c.connector_type.as_str() {
        "passive_tls" => log_watch::poll(state, tenant, c).await,
        "vault_pki" => ConnectorOutput {
            assets: vault_pki::discover(&state.http_client, c).await,
            results: Vec::new(),
        },
        "cert_manager" => ConnectorOutput {
            assets: cert_manager::discover_standalone(&state.http_client, c).await,
            results: Vec::new(),
        },
        // Context only: CIs are stored per tenant and merged into business
        // context at read time; they are not crypto assets themselves.
        "cmdb" => {
            match cmdb::run(state, tenant, c).await {
                Ok(n) => {
                    tracing::info!(connector = %c.name, tenant, cis = n, "cmdb: context synced")
                }
                Err(e) => {
                    tracing::warn!(connector = %c.name, tenant, error = %e, "cmdb: sync skipped")
                }
            }
            ConnectorOutput::default()
        }
        _ => ConnectorOutput::default(),
    }
}

/// A connector may be pinned to one tenant with a `tenant:<org>` tag; without
/// it, it applies to every tenant (like the other config-level connectors).
pub fn applies_to_tenant(c: &ConnectorConfig, tenant: &str) -> bool {
    match tag_value(c, "tenant") {
        Some(t) => t == tenant,
        None => true,
    }
}

/// The value of a `key:value` tag, if present.
pub fn tag_value<'a>(c: &'a ConnectorConfig, key: &str) -> Option<&'a str> {
    c.tags.iter().find_map(|t| {
        t.strip_prefix(key)
            .and_then(|rest| rest.strip_prefix(':'))
            .map(str::trim)
    })
}

/// A numeric `key:N` tag, else `default`.
pub fn tag_num<T: std::str::FromStr>(c: &ConnectorConfig, key: &str, default: T) -> T {
    tag_value(c, key)
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Is a bare flag tag (e.g. `insecure`) present?
pub fn has_flag(c: &ConnectorConfig, flag: &str) -> bool {
    c.tags.iter().any(|t| t == flag)
}

/// Connector tags worth copying onto discovered assets — i.e. everything
/// except this module's configuration knobs (paths, env-var names, limits).
pub fn carry_tags(c: &ConnectorConfig) -> Vec<String> {
    const CONFIG_PREFIXES: &[&str] = &[
        "token_env:",
        "ca_cert:",
        "namespace:",
        "mounts:",
        "max_",
        "tenant:",
        "watch_secs:",
        "insecure",
        "issued_certs",
        "no_cert_manager",
        "k8s_namespace:",
    ];
    c.tags
        .iter()
        .filter(|t| !CONFIG_PREFIXES.iter().any(|p| t.starts_with(p)))
        .cloned()
        .collect()
}

/// Make an id component safe and stable (asset ids are also URL path parts).
pub fn id_part(s: &str) -> String {
    let mut out: String = s
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
                ch
            } else {
                '-'
            }
        })
        .collect();
    out.truncate(200);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(tags: &[&str]) -> ConnectorConfig {
        ConnectorConfig {
            name: "c".into(),
            connector_type: "passive_tls".into(),
            environment: "prod".into(),
            endpoints: vec![],
            tags: tags.iter().map(|s| s.to_string()).collect(),
        }
    }

    #[test]
    fn handles_only_this_modules_types() {
        assert!(handles("passive_tls"));
        assert!(handles("vault_pki"));
        assert!(handles("cert_manager"));
        assert!(!handles("kubernetes"));
        assert!(!handles("generic"));
        // The shared dispatch treats them as API connectors (not endpoint lists).
        assert!(crate::cloud::is_api_connector("vault_pki"));
    }

    #[test]
    fn tag_helpers() {
        let c = conn(&["tenant:acme", "max_servers:10", "insecure", "team:payments"]);
        assert_eq!(tag_value(&c, "tenant"), Some("acme"));
        assert_eq!(tag_num(&c, "max_servers", 5usize), 10);
        assert_eq!(tag_num(&c, "max_certs", 7usize), 7);
        assert!(has_flag(&c, "insecure"));
        assert!(applies_to_tenant(&c, "acme"));
        assert!(!applies_to_tenant(&c, "other"));
        assert!(applies_to_tenant(&conn(&[]), "anyone"));
        assert_eq!(carry_tags(&c), vec!["team:payments".to_string()]);
    }

    #[test]
    fn upload_route_is_an_assets_write() {
        let p = crate::rbac::route_permission(&axum::http::Method::POST, "/api/assets/passive-tls");
        assert_eq!(p, "assets:write");
    }

    #[test]
    fn id_parts_are_sanitized() {
        assert_eq!(
            id_part("10.0.0.1:443|api.example.com"),
            "10.0.0.1-443-api.example.com"
        );
    }
}
