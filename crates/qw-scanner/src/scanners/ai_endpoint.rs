//! AI service endpoints: self-hosted inference servers, OpenAI-compatible
//! APIs, vector databases and MCP servers.
//!
//! For each declared target (`host:port`, `http://host:port`, or
//! `https://host:port[/path]`) the scanner works out what is listening and
//! how it is exposed, using only read-only requests:
//!
//! | service | identifying request |
//! |---------|---------------------|
//! | Ollama | `GET /api/version`, then `GET /api/tags` (model list) |
//! | Hugging Face TGI | `GET /info` (`model_id`) |
//! | NVIDIA Triton | `GET /v2` (`name: triton`) |
//! | Qdrant | `GET /` (`title` mentions qdrant), `GET /collections` |
//! | Weaviate | `GET /v1/meta` |
//! | Chroma | `GET /api/v2/heartbeat` or `/api/v1/heartbeat` |
//! | OpenAI-compatible (vLLM, llama.cpp, LM Studio, LocalAI, ...) | `GET /v1/models` |
//! | MCP (streamable HTTP) | `POST <path or /mcp>` JSON-RPC `initialize` |
//!
//! Nothing is generated, written or deleted: no prompts are sent and no tool
//! is called (an MCP `initialize` only exchanges capabilities).
//!
//! Findings (all `CryptoAssetType::AiService`, `location.source_type =
//! "ai_endpoint"`, `location.path` = the base URL, so they merge into one
//! CBOM service):
//! * plaintext HTTP -> `ExposedService` (High): prompts, completions,
//!   embeddings and tokens cross the network unencrypted;
//! * a model list or the API itself answered without credentials ->
//!   `ExposedService` (High; MCP Critical: anyone can call its tools);
//! * HTTPS: the hybrid-TLS canary ([`crate::canary`]) records the negotiated
//!   key-exchange group, so the finding says whether the session is protected
//!   with X25519MLKEM768 (`Hybrid`) or a classical, harvest-now-decrypt-later
//!   exposed group (`MissingPqc`).
//!
//! Metadata keys: `ai_service`, `transport` (`http`/`https`), `authenticated`
//! (`true`/`false`/`unknown`), `models_exposed`, `server_version`,
//! `tls_version`, `cipher_suite`, `key_exchange_group`.

use std::collections::HashMap;
use std::time::Duration;

use async_trait::async_trait;
use chrono::Utc;
use serde_json::Value;

use crate::registry::{Scanner, ScannerError};
use crate::types::*;

pub struct AiEndpointScanner {
    config: AiEndpointScannerConfig,
}

impl AiEndpointScanner {
    pub fn new(config: AiEndpointScannerConfig) -> Self {
        Self { config }
    }
}

/// What a probe learned about one endpoint.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Identified {
    /// ollama | tgi | triton | qdrant | weaviate | chroma | openai-compatible | mcp
    pub service: String,
    pub display: String,
    pub version: Option<String>,
    /// `Some(true)` the API demanded credentials; `Some(false)` it answered
    /// without any; `None` could not tell.
    pub authenticated: Option<bool>,
    pub models: Vec<String>,
}

/// A minimal HTTP response, so identification is testable without a network.
#[derive(Debug, Clone)]
pub struct Reply {
    pub status: u16,
    pub server: Option<String>,
    pub body: String,
}

impl Reply {
    fn json(&self) -> Option<Value> {
        let b = self.body.trim();
        // MCP streamable HTTP may answer as an SSE stream: `data: {...}`.
        let b = b
            .lines()
            .find_map(|l| l.strip_prefix("data:"))
            .map(str::trim)
            .unwrap_or(b);
        serde_json::from_str(b).ok()
    }
    fn ok(&self) -> bool {
        (200..300).contains(&self.status)
    }
    fn denied(&self) -> bool {
        matches!(self.status, 401 | 403)
    }
}

const MCP_INIT: &str = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"quantawatch-scanner","version":"1"}}}"#;

/// Identify the service behind `base` with `get(path)` / `post(path, body)`.
/// Generic over the transport so it runs against fixtures in tests.
pub async fn identify<G, GF, P, PF>(base_path: &str, get: G, post: P) -> Option<Identified>
where
    G: Fn(String) -> GF,
    GF: std::future::Future<Output = Option<Reply>>,
    P: Fn(String, String) -> PF,
    PF: std::future::Future<Output = Option<Reply>>,
{
    let names = |v: &Value, arr: &str, key: &str| -> Vec<String> {
        v[arr]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|m| m[key].as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };

    // An explicit MCP path is probed first.
    let mcp_path = if base_path.contains("mcp") || base_path.contains("sse") {
        Some(base_path.to_string())
    } else {
        None
    };
    if let Some(p) = &mcp_path {
        if let Some(id) = probe_mcp(p, &post).await {
            return Some(id);
        }
    }

    // Ollama.
    if let Some(r) = get("/api/version".into()).await {
        if let Some(v) = r.json().filter(|_| r.ok()) {
            if let Some(ver) = v["version"].as_str() {
                let tags = get("/api/tags".into()).await;
                let (auth, models) = match &tags {
                    Some(t) if t.ok() => (Some(false), {
                        let j = t.json().unwrap_or_default();
                        names(&j, "models", "name")
                    }),
                    Some(t) if t.denied() => (Some(true), Vec::new()),
                    _ => (None, Vec::new()),
                };
                return Some(Identified {
                    service: "ollama".into(),
                    display: "Ollama inference server".into(),
                    version: Some(ver.to_string()),
                    authenticated: auth,
                    models,
                });
            }
        }
    }
    // Hugging Face Text Generation Inference.
    if let Some(r) = get("/info".into()).await {
        if let Some(v) = r.json().filter(|_| r.ok()) {
            if let Some(model) = v["model_id"].as_str() {
                return Some(Identified {
                    service: "tgi".into(),
                    display: "Text Generation Inference server".into(),
                    version: v["version"].as_str().map(str::to_string),
                    authenticated: Some(false),
                    models: vec![model.to_string()],
                });
            }
        }
    }
    // NVIDIA Triton.
    if let Some(r) = get("/v2".into()).await {
        if let Some(v) = r.json().filter(|_| r.ok()) {
            if v["name"].as_str() == Some("triton") {
                return Some(Identified {
                    service: "triton".into(),
                    display: "Triton inference server".into(),
                    version: v["version"].as_str().map(str::to_string),
                    authenticated: Some(false),
                    models: Vec::new(),
                });
            }
        }
    }
    // Qdrant.
    if let Some(r) = get("/".into()).await {
        if let Some(v) = r.json().filter(|_| r.ok()) {
            if v["title"]
                .as_str()
                .is_some_and(|t| t.to_ascii_lowercase().contains("qdrant"))
            {
                let coll = get("/collections".into()).await;
                let auth = coll.as_ref().map(|c| c.denied());
                let models = coll
                    .filter(|c| c.ok())
                    .and_then(|c| c.json())
                    .map(|j| names(&j["result"], "collections", "name"))
                    .unwrap_or_default();
                return Some(Identified {
                    service: "qdrant".into(),
                    display: "Qdrant vector database".into(),
                    version: v["version"].as_str().map(str::to_string),
                    authenticated: auth,
                    models,
                });
            }
        }
    }
    // Weaviate.
    if let Some(r) = get("/v1/meta".into()).await {
        if r.denied() {
            // Weaviate with API-key auth rejects /v1/meta.
        } else if let Some(v) = r.json().filter(|_| r.ok()) {
            if v.get("modules").is_some() && v.get("version").is_some() {
                return Some(Identified {
                    service: "weaviate".into(),
                    display: "Weaviate vector database".into(),
                    version: v["version"].as_str().map(str::to_string),
                    authenticated: Some(false),
                    models: Vec::new(),
                });
            }
        }
    }
    // Chroma.
    for p in ["/api/v2/heartbeat", "/api/v1/heartbeat"] {
        if let Some(r) = get(p.into()).await {
            if let Some(v) = r.json().filter(|_| r.ok()) {
                if v.get("nanosecond heartbeat").is_some() {
                    return Some(Identified {
                        service: "chroma".into(),
                        display: "Chroma vector database".into(),
                        version: None,
                        authenticated: None,
                        models: Vec::new(),
                    });
                }
            }
        }
    }
    // OpenAI-compatible APIs (vLLM, llama.cpp server, LM Studio, LocalAI...).
    if let Some(r) = get("/v1/models".into()).await {
        if r.ok() {
            if let Some(v) = r.json() {
                if v["data"].is_array() {
                    let server = r.server.clone().unwrap_or_default();
                    return Some(Identified {
                        service: "openai-compatible".into(),
                        display: if server.is_empty() {
                            "OpenAI-compatible model API".into()
                        } else {
                            format!("OpenAI-compatible model API ({server})")
                        },
                        version: None,
                        authenticated: Some(false),
                        models: names(&v, "data", "id"),
                    });
                }
            }
        } else if r.denied() && openai_auth_error(&r) {
            // Anthropic's Messages API answers with `{"type":"error", ...}`.
            let anthropic = r.json().is_some_and(|v| v["type"] == "error");
            return Some(Identified {
                service: if anthropic {
                    "anthropic-api"
                } else {
                    "openai-compatible"
                }
                .into(),
                display: if anthropic {
                    "Anthropic-style model API"
                } else {
                    "OpenAI-compatible model API"
                }
                .into(),
                version: None,
                authenticated: Some(true),
                models: Vec::new(),
            });
        }
    }
    // MCP on the conventional path, when no explicit one was given.
    if mcp_path.is_none() {
        if let Some(id) = probe_mcp("/mcp", &post).await {
            return Some(id);
        }
    }
    None
}

/// A 401/403 from `/v1/models` in the OpenAI error shape
/// (`{"error": {"message": ..., "type": ...}}`) or naming an API key / bearer
/// token: an OpenAI-compatible API that demands credentials.
fn openai_auth_error(r: &Reply) -> bool {
    if let Some(v) = r.json() {
        let e = &v["error"];
        if e["message"].is_string() || e["type"].is_string() || e.is_string() {
            return true;
        }
    }
    let b = r.body.to_ascii_lowercase();
    b.contains("api key") || b.contains("api_key") || b.contains("bearer")
}

async fn probe_mcp<P, PF>(path: &str, post: &P) -> Option<Identified>
where
    P: Fn(String, String) -> PF,
    PF: std::future::Future<Output = Option<Reply>>,
{
    let r = post(path.to_string(), MCP_INIT.to_string()).await?;
    if r.denied() {
        // An auth challenge on an MCP path: it exists and demands credentials
        // (the MCP authorization spec answers 401 with WWW-Authenticate).
        return Some(Identified {
            service: "mcp".into(),
            display: "MCP server".into(),
            version: None,
            authenticated: Some(true),
            models: Vec::new(),
        });
    }
    let v = r.json().filter(|_| r.ok())?;
    let info = &v["result"]["serverInfo"];
    if !info.is_object() {
        return None;
    }
    let name = info["name"].as_str().unwrap_or("MCP server");
    Some(Identified {
        service: "mcp".into(),
        display: format!("MCP server ({name})"),
        version: info["version"].as_str().map(str::to_string),
        authenticated: Some(false),
        models: Vec::new(),
    })
}

/// `host:port` / URL -> candidate base URLs (scheme://host:port) and path.
fn bases(target: &str) -> (Vec<String>, String) {
    let t = target.trim().trim_end_matches('/');
    let (scheme, rest) = match t.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, t),
    };
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].to_string()),
        None => (rest, String::new()),
    };
    let list = match scheme.as_deref() {
        Some("http") => vec![format!("http://{hostport}")],
        Some("https") => vec![format!("https://{hostport}")],
        // No scheme: try TLS first, then plaintext.
        _ => vec![format!("https://{hostport}"), format!("http://{hostport}")],
    };
    (list, path)
}

fn client(timeout: Duration) -> Option<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(timeout)
        .connect_timeout(timeout)
        // Identification only; the TLS posture is measured by the canary.
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent("quantawatch-scanner")
        .build()
        .ok()
}

async fn fetch(req: reqwest::RequestBuilder) -> Option<Reply> {
    let resp = req.send().await.ok()?;
    let status = resp.status().as_u16();
    let server = resp
        .headers()
        .get(reqwest::header::SERVER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    // Cap what we read: identification needs only the start of a response.
    let bytes = resp.bytes().await.ok()?;
    let body = String::from_utf8_lossy(&bytes[..bytes.len().min(256 * 1024)]).to_string();
    Some(Reply {
        status,
        server,
        body,
    })
}

#[async_trait]
impl Scanner for AiEndpointScanner {
    fn id(&self) -> &str {
        "ai_endpoint"
    }
    fn display_name(&self) -> &str {
        "AI Service Endpoints"
    }
    fn categories(&self) -> Vec<FindingCategory> {
        vec![
            FindingCategory::ExposedService,
            FindingCategory::MissingPqc,
            FindingCategory::PqcReady,
        ]
    }
    fn supports(&self, target_type: &TargetType) -> bool {
        matches!(target_type, TargetType::AiEndpoint)
    }

    async fn scan(&self, target: &ScanTarget) -> Result<ScanResult, ScannerError> {
        let started_at = Utc::now();
        let timeout = Duration::from_secs(self.config.timeout_secs.max(1));
        let c = client(timeout).ok_or_else(|| ScannerError::Other("http client".into()))?;
        let (candidates, path) = bases(&target.address);

        let mut found = None;
        for base in candidates {
            let get = |p: String| {
                let c = c.clone();
                let url = format!("{base}{p}");
                async move { fetch(c.get(url)).await }
            };
            let post = |p: String, body: String| {
                let c = c.clone();
                let url = format!("{base}{p}");
                async move {
                    fetch(
                        c.post(url)
                            .header("content-type", "application/json")
                            .header("accept", "application/json, text/event-stream")
                            .body(body),
                    )
                    .await
                }
            };
            if let Some(id) = identify(&path, get, post).await {
                found = Some((base.clone(), id));
                break;
            }
        }
        let Some((base, id)) = found else {
            return Err(ScannerError::ConnectionFailed(format!(
                "no AI service identified at {}",
                target.address
            )));
        };

        let tls = if base.starts_with("https://") {
            let hostport = base.trim_start_matches("https://").to_string();
            Some(crate::canary::run_canary(&hostport, timeout).await)
        } else {
            None
        };
        let findings = findings_for(&base, &path, &id, tls.as_ref());
        Ok(ScanResult {
            scanner_id: "ai_endpoint".into(),
            target_id: target.id.clone(),
            started_at,
            completed_at: Utc::now(),
            findings,
            status: ScanStatus::Completed,
            error: None,
        })
    }
}

/// Findings for an identified endpoint (pure; tested).
pub fn findings_for(
    base: &str,
    path: &str,
    id: &Identified,
    tls: Option<&crate::canary::CanaryReport>,
) -> Vec<Finding> {
    let location = format!("{base}{path}");
    let https = base.starts_with("https://");
    let mut meta: HashMap<String, String> = HashMap::new();
    meta.insert("ai_service".into(), id.service.clone());
    meta.insert("service_name".into(), id.display.clone());
    meta.insert(
        "transport".into(),
        if https { "https" } else { "http" }.into(),
    );
    meta.insert(
        "authenticated".into(),
        match id.authenticated {
            Some(true) => "true",
            Some(false) => "false",
            None => "unknown",
        }
        .into(),
    );
    if !id.models.is_empty() {
        meta.insert("models_exposed".into(), id.models.len().to_string());
    }
    if let Some(v) = &id.version {
        meta.insert("server_version".into(), v.clone());
    }

    // TLS facts from the canary's hybrid-preferred handshake.
    let mut protocol_version = None;
    let mut tls_pqc = PqcStatus::Unknown;
    let mut group = None;
    if let Some(r) = tls {
        let probe = r
            .probes
            .iter()
            .find(|p| p.name == "hybrid-preferred" && p.outcome == crate::canary::ProbeOutcome::Ok)
            .or_else(|| {
                r.probes
                    .iter()
                    .find(|p| p.outcome == crate::canary::ProbeOutcome::Ok)
            });
        if let Some(p) = probe {
            protocol_version = p.tls_version.clone();
            if let Some(v) = &p.tls_version {
                meta.insert("tls_version".into(), v.clone());
            }
            if let Some(cs) = &p.cipher_suite {
                meta.insert("cipher_suite".into(), cs.clone());
            }
            if let Some(g) = &p.negotiated_group {
                meta.insert("key_exchange_group".into(), g.clone());
                group = Some(g.clone());
                tls_pqc = if g.to_ascii_uppercase().contains("MLKEM") {
                    if g.to_ascii_uppercase().starts_with("MLKEM") {
                        PqcStatus::PqcReady
                    } else {
                        PqcStatus::Hybrid
                    }
                } else {
                    PqcStatus::ClassicalSecure
                };
            }
        }
    }

    let what = if id.models.is_empty() {
        id.display.clone()
    } else {
        let shown: Vec<_> = id.models.iter().take(5).cloned().collect();
        format!(
            "{} serving {} ({}{})",
            id.display,
            if id.models.len() == 1 {
                "1 model".to_string()
            } else {
                format!("{} models", id.models.len())
            },
            shown.join(", "),
            if id.models.len() > 5 { ", ..." } else { "" }
        )
    };
    let mk = |category: FindingCategory,
              severity: FindingSeverity,
              title: String,
              description: String,
              remediation: &str,
              pqc: PqcStatus| Finding {
        id: uuid::Uuid::new_v4().to_string(),
        category,
        severity,
        title,
        description,
        asset: CryptoAsset {
            id: uuid::Uuid::new_v4().to_string(),
            asset_type: CryptoAssetType::AiService,
            name: id.display.clone(),
            algorithm: group.clone(),
            key_length: None,
            protocol_version: protocol_version.clone(),
            location: AssetLocation {
                source_type: "ai_endpoint".into(),
                path: location.clone(),
                line: None,
            },
            discovered_by: "ai_endpoint".into(),
            discovered_at: Utc::now(),
        },
        remediation: Some(remediation.to_string()),
        pqc_status: pqc,
        metadata: meta.clone(),
    };

    let mut out = Vec::new();
    if !https {
        out.push(mk(
            FindingCategory::ExposedService,
            FindingSeverity::High,
            format!("{} over plaintext HTTP", id.display),
            format!(
                "{what} at {location} accepts plaintext HTTP. Prompts, completions, embeddings and any API tokens cross the network unencrypted, readable by anyone on the path today - not only by a future quantum computer."
            ),
            "Terminate TLS 1.3 in front of the service (reverse proxy or sidecar) with the hybrid X25519MLKEM768 group enabled, and stop listening on plaintext.",
            PqcStatus::ClassicalWeak,
        ));
    }
    if id.authenticated == Some(false) {
        let (sev, extra) = if id.service == "mcp" {
            (
                FindingSeverity::Critical,
                " Any client that reaches it can list and call its tools.",
            )
        } else {
            (FindingSeverity::High, "")
        };
        out.push(mk(
            FindingCategory::ExposedService,
            sev,
            format!("{} answers without authentication", id.display),
            format!("{what} at {location} answered without credentials.{extra}"),
            "Require authentication (API keys or OAuth / mTLS at a proxy) and restrict the listener to the networks that need it.",
            if https { tls_pqc } else { PqcStatus::ClassicalWeak },
        ));
    }
    if https {
        let (cat, sev, title, desc, fix) = match tls_pqc {
            PqcStatus::Hybrid | PqcStatus::PqcReady => (
                FindingCategory::PqcReady,
                FindingSeverity::Info,
                format!("{} negotiates post-quantum TLS", id.display),
                format!(
                    "{what} at {location} negotiated {} with a PQC-capable client: traffic is protected against harvest-now-decrypt-later.",
                    group.clone().unwrap_or_default()
                ),
                "Keep the hybrid group enabled; plan to require it once clients support it (see the hybrid canary).",
            ),
            PqcStatus::ClassicalSecure => (
                FindingCategory::MissingPqc,
                FindingSeverity::Medium,
                format!("{} uses classical TLS key exchange", id.display),
                format!(
                    "{what} at {location} negotiated {} even though the client offered X25519MLKEM768. Recorded traffic - prompts, outputs, embeddings - can be decrypted once a cryptographically relevant quantum computer exists.",
                    group.clone().unwrap_or_else(|| "a classical group".into())
                ),
                "Enable the hybrid X25519MLKEM768 group on the TLS terminator (OpenSSL 3.5+, BoringSSL, rustls with aws-lc-rs, Go 1.24+).",
            ),
            _ => (
                FindingCategory::MissingPqc,
                FindingSeverity::Low,
                format!("{} over TLS (key exchange not measured)", id.display),
                format!("{what} at {location} is served over TLS, but the handshake could not be fingerprinted."),
                "Run the TLS scanner or the hybrid canary against this endpoint.",
            ),
        };
        out.push(mk(cat, sev, title, desc, fix, tls_pqc));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    type Routes = HashMap<String, Reply>;

    fn reply(status: u16, body: &str) -> Reply {
        Reply {
            status,
            server: None,
            body: body.to_string(),
        }
    }

    async fn run(routes: Routes, path: &str) -> Option<Identified> {
        let r = Arc::new(routes);
        let r2 = r.clone();
        identify(
            path,
            move |p: String| {
                let r = r.clone();
                async move { r.get(&format!("GET {p}")).cloned() }
            },
            move |p: String, _b: String| {
                let r = r2.clone();
                async move { r.get(&format!("POST {p}")).cloned() }
            },
        )
        .await
    }

    #[tokio::test]
    async fn identifies_open_ollama() {
        let routes = Routes::from([
            (
                "GET /api/version".into(),
                reply(200, r#"{"version":"0.12.3"}"#),
            ),
            (
                "GET /api/tags".into(),
                reply(
                    200,
                    r#"{"models":[{"name":"llama3.2:3b"},{"name":"nomic-embed-text"}]}"#,
                ),
            ),
        ]);
        let id = run(routes, "").await.unwrap();
        assert_eq!(id.service, "ollama");
        assert_eq!(id.authenticated, Some(false));
        assert_eq!(id.models.len(), 2);
        let f = findings_for("http://10.0.0.5:11434", "", &id, None);
        assert_eq!(f.len(), 2, "plaintext + unauthenticated");
        assert!(f
            .iter()
            .all(|x| x.asset.location.path == "http://10.0.0.5:11434"));
        assert!(f
            .iter()
            .all(|x| matches!(x.category, FindingCategory::ExposedService)));
        assert_eq!(f[0].metadata["transport"], "http");
        assert_eq!(f[0].metadata["models_exposed"], "2");
        assert!(f[1].description.contains("llama3.2:3b"));
    }

    #[tokio::test]
    async fn identifies_openai_compatible_and_auth() {
        let open = Routes::from([(
            "GET /v1/models".into(),
            reply(
                200,
                r#"{"object":"list","data":[{"id":"meta-llama/Llama-3.1-8B-Instruct"}]}"#,
            ),
        )]);
        let id = run(open, "").await.unwrap();
        assert_eq!(id.service, "openai-compatible");
        assert_eq!(id.authenticated, Some(false));

        let locked = Routes::from([(
            "GET /v1/models".into(),
            reply(401, r#"{"error":"Invalid API key"}"#),
        )]);
        let id = run(locked, "").await.unwrap();
        assert_eq!(id.authenticated, Some(true));

        // The OpenAI error shape, without the words "API key".
        let bearer = Routes::from([(
            "GET /v1/models".into(),
            reply(
                401,
                r#"{"error":{"message":"Missing bearer authentication in header","type":"invalid_request_error"}}"#,
            ),
        )]);
        let id = run(bearer, "").await.unwrap();
        assert_eq!(id.service, "openai-compatible");
        assert_eq!(id.authenticated, Some(true));

        let anthropic = Routes::from([(
            "GET /v1/models".into(),
            reply(
                401,
                r#"{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}"#,
            ),
        )]);
        let id = run(anthropic, "").await.unwrap();
        assert_eq!(id.service, "anthropic-api");
    }

    #[tokio::test]
    async fn identifies_mcp_over_sse_and_vector_dbs() {
        let mcp = Routes::from([(
            "POST /mcp".into(),
            reply(
                200,
                "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"serverInfo\":{\"name\":\"files\",\"version\":\"1.2\"}}}\n\n",
            ),
        )]);
        let id = run(mcp, "").await.unwrap();
        assert_eq!(id.service, "mcp");
        assert_eq!(id.display, "MCP server (files)");
        let f = findings_for("https://mcp.internal:8443", "/mcp", &id, None);
        assert!(f.iter().any(|x| x.severity == FindingSeverity::Critical));

        let q = Routes::from([
            (
                "GET /".into(),
                reply(
                    200,
                    r#"{"title":"qdrant - vector search engine","version":"1.15.0"}"#,
                ),
            ),
            (
                "GET /collections".into(),
                reply(200, r#"{"result":{"collections":[{"name":"docs"}]}}"#),
            ),
        ]);
        let id = run(q, "").await.unwrap();
        assert_eq!(id.service, "qdrant");
        assert_eq!(id.models, vec!["docs".to_string()]);
    }

    #[tokio::test]
    async fn unknown_service_is_none() {
        let routes = Routes::from([("GET /".into(), reply(200, "<html>hello</html>"))]);
        assert!(run(routes, "").await.is_none());
    }

    #[test]
    fn https_classical_and_hybrid() {
        use crate::canary::{CanaryReport, CanaryVerdict, HandshakeProbe, ProbeOutcome};
        let probe = |g: &str| HandshakeProbe {
            name: "hybrid-preferred".into(),
            offered_groups: vec![],
            client_hello_bytes: 0,
            client_hello_segments: 2,
            outcome: ProbeOutcome::Ok,
            negotiated_group: Some(g.into()),
            hello_retry_request: false,
            hrr_selected_group: None,
            tls_version: Some("TLSv1.3".into()),
            cipher_suite: Some("TLS13_AES_256_GCM_SHA384".into()),
            elapsed_ms: 1,
            attempts: 1,
            error: None,
        };
        let report = |g: &str| CanaryReport {
            target: "x".into(),
            host: "x".into(),
            port: 443,
            tested_at: Utc::now(),
            verdict: CanaryVerdict::Inconclusive,
            safe_to_require_hybrid: false,
            summary: String::new(),
            observations: vec![],
            probes: vec![probe(g)],
        };
        let id = Identified {
            service: "tgi".into(),
            display: "Text Generation Inference server".into(),
            authenticated: Some(true),
            ..Default::default()
        };
        let f = findings_for("https://tgi:443", "", &id, Some(&report("X25519")));
        assert_eq!(f.len(), 1);
        assert!(matches!(f[0].category, FindingCategory::MissingPqc));
        assert_eq!(f[0].metadata["key_exchange_group"], "X25519");
        let f = findings_for("https://tgi:443", "", &id, Some(&report("X25519MLKEM768")));
        assert_eq!(f[0].pqc_status, PqcStatus::Hybrid);
    }

    #[test]
    fn target_forms() {
        assert_eq!(
            bases("10.0.0.5:11434"),
            (
                vec![
                    "https://10.0.0.5:11434".to_string(),
                    "http://10.0.0.5:11434".to_string()
                ],
                String::new()
            )
        );
        assert_eq!(
            bases("https://mcp.example/mcp/"),
            (vec!["https://mcp.example".to_string()], "/mcp".to_string())
        );
    }
}
