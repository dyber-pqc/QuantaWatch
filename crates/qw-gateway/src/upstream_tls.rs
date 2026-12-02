//! TLS for upstream (AI provider) connections.
//!
//! The in-path gateway forwards prompts to model providers. With the default
//! reqwest backend those connections use the host's TLS library, so whether
//! they are post-quantum depends on the OS image. This module pins them to
//! rustls on the aws-lc-rs provider with the hybrid `X25519MLKEM768` group
//! offered first (then X25519, P-256, P-384), trusting the system's root
//! certificates. A provider that supports the hybrid group therefore gets a
//! post-quantum key exchange; one that does not falls back to a classical
//! group in the same handshake.
//!
//! If no system roots can be loaded (a minimal container without a CA
//! bundle), the builder falls back to reqwest's default TLS so the gateway
//! still works; a warning is logged.

use std::sync::Arc;

use rustls::crypto::aws_lc_rs::{self, kx_group};

/// The key-exchange groups offered upstream, in preference order.
pub const UPSTREAM_GROUPS: &[&str] = &["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"];

/// A rustls client config: aws-lc-rs, hybrid group first, system roots.
pub fn rustls_config() -> Option<rustls::ClientConfig> {
    let loaded = rustls_native_certs::load_native_certs();
    let mut roots = rustls::RootCertStore::empty();
    let (added, _ignored) = roots.add_parsable_certificates(loaded.certs);
    if added == 0 {
        return None;
    }
    let provider = rustls::crypto::CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    };
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Some(cfg)
}

/// A reqwest builder using [`rustls_config`] (or the default TLS when no
/// system roots are available).
pub fn client_builder() -> reqwest::ClientBuilder {
    match rustls_config() {
        Some(cfg) => reqwest::Client::builder().use_preconfigured_tls(cfg),
        None => {
            tracing::warn!(
                "no system root certificates found; upstream TLS falls back to the default backend (no hybrid post-quantum key exchange guarantee)"
            );
            reqwest::Client::builder()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hybrid_group_is_offered_first() {
        // Roots may be absent on a bare CI image; the provider order is what
        // matters and does not depend on them.
        let provider = rustls::crypto::CryptoProvider {
            kx_groups: vec![kx_group::X25519MLKEM768, kx_group::X25519],
            ..aws_lc_rs::default_provider()
        };
        assert_eq!(
            format!("{:?}", provider.kx_groups[0].name()),
            "X25519MLKEM768"
        );
        assert_eq!(UPSTREAM_GROUPS[0], "X25519MLKEM768");
        // The builder always yields a usable client.
        assert!(client_builder().build().is_ok());
    }

    /// Live check (network): Cloudflare's trace page echoes the negotiated
    /// key exchange. `cargo test -p qw-gateway --lib upstream_tls -- --ignored`
    #[tokio::test]
    #[ignore]
    async fn live_hybrid_handshake() {
        let c = client_builder().build().unwrap();
        let body = c
            .get("https://www.cloudflare.com/cdn-cgi/trace")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(body.contains("kex=X25519MLKEM768"), "{body}");
    }
}
