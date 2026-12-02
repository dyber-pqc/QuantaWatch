//! Minimal OCI distribution-spec client: resolve `registry/repo:tag` (or
//! `@sha256:...`), negotiate anonymous or credentialed bearer/basic auth from
//! the registry's `WWW-Authenticate` challenge, pick a platform from an image
//! index, and materialize the image as an OCI image-layout directory that the
//! image scanner then reads like any local layout.
//!
//! Every blob is size-capped and verified against its sha256 digest.
//! Credentials are never logged.

use crate::registry::ScannerError;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::Path;

const MANIFEST_ACCEPT: &str = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.docker.distribution.manifest.v2+json";
const MAX_MANIFEST: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// Registry host[:port] as written ("docker.io", "ghcr.io", "localhost:5000").
    pub registry: String,
    pub repository: String,
    /// Tag or digest.
    pub reference: String,
}

impl ImageRef {
    /// The API host for the registry (Docker Hub's API is not docker.io).
    pub fn api_host(&self) -> &str {
        if self.registry == "docker.io" || self.registry == "index.docker.io" {
            "registry-1.docker.io"
        } else {
            &self.registry
        }
    }

    fn base_url(&self) -> String {
        let host = self.api_host();
        let plain = host.starts_with("localhost") || host.starts_with("127.0.0.1");
        format!(
            "{}://{host}/v2/{}",
            if plain { "http" } else { "https" },
            self.repository
        )
    }
}

impl std::fmt::Display for ImageRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sep = if self.reference.contains(':') {
            '@'
        } else {
            ':'
        };
        write!(
            f,
            "{}/{}{sep}{}",
            self.registry, self.repository, self.reference
        )
    }
}

/// Parse a docker-style image reference.
pub fn parse_ref(s: &str) -> Option<ImageRef> {
    let s = s.trim().trim_start_matches("docker://");
    if s.is_empty() || s.contains(char::is_whitespace) || s.contains('\\') {
        return None;
    }
    let (name, reference) = if let Some((n, d)) = s.split_once('@') {
        (n, d.to_string())
    } else {
        let last_slash = s.rfind('/').map(|i| i + 1).unwrap_or(0);
        match s[last_slash..].rfind(':') {
            Some(i) => (&s[..last_slash + i], s[last_slash + i + 1..].to_string()),
            None => (s, "latest".to_string()),
        }
    };
    if reference.is_empty() || name.is_empty() {
        return None;
    }
    let (registry, mut repo) = match name.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first.to_string(), rest.to_string())
        }
        _ => ("docker.io".to_string(), name.to_string()),
    };
    if registry == "docker.io" && !repo.contains('/') {
        repo = format!("library/{repo}");
    }
    let valid = repo.chars().all(|c| {
        c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '/' | '.' | '_' | '-')
    });
    valid.then_some(ImageRef {
        registry,
        repository: repo,
        reference,
    })
}

/// Credentials: "user:password" -> basic (exchanged for a bearer token when
/// the registry asks for one); anything else is used as a bearer token.
#[derive(Clone)]
pub enum Credentials {
    Basic(String, String),
    Bearer(String),
}

impl Credentials {
    pub fn from_secret(s: &str) -> Option<Self> {
        let s = s.trim();
        if s.is_empty() {
            return None;
        }
        Some(match s.split_once(':') {
            Some((u, p)) => Self::Basic(u.to_string(), p.to_string()),
            None => Self::Bearer(s.to_string()),
        })
    }
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(<redacted>)")
    }
}

/// Parse `Bearer realm="...",service="...",scope="..."`.
pub fn parse_challenge(h: &str) -> Option<(String, Vec<(String, String)>)> {
    let (scheme, rest) = h.trim().split_once(' ')?;
    let mut params = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let (k, after) = s.split_once('=')?;
        let after = after.trim_start();
        let (v, tail) = if let Some(q) = after.strip_prefix('"') {
            let end = q.find('"')?;
            (&q[..end], &q[end + 1..])
        } else {
            match after.find(',') {
                Some(i) => (&after[..i], &after[i..]),
                None => (after, ""),
            }
        };
        params.push((k.trim().to_ascii_lowercase(), v.to_string()));
        s = tail.trim_start_matches([',', ' ']);
    }
    Some((scheme.to_ascii_lowercase(), params))
}

pub struct PullResult {
    pub manifest_digest: String,
    pub platform: Option<String>,
}

struct Session {
    client: reqwest::Client,
    image: ImageRef,
    creds: Option<Credentials>,
    auth_header: Option<String>,
}

fn err(m: impl Into<String>) -> ScannerError {
    ScannerError::ConnectionFailed(m.into())
}

impl Session {
    async fn get(
        &mut self,
        url: &str,
        accept: Option<&str>,
    ) -> Result<reqwest::Response, ScannerError> {
        for attempt in 0..2 {
            let mut req = self.client.get(url);
            if let Some(a) = accept {
                req = req.header(reqwest::header::ACCEPT, a);
            }
            if let Some(h) = &self.auth_header {
                req = req.header(reqwest::header::AUTHORIZATION, h);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| err(format!("registry request failed: {e}")))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                let challenge = resp
                    .headers()
                    .get(reqwest::header::WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string)
                    .ok_or_else(|| err("registry returned 401 without an auth challenge"))?;
                self.authenticate(&challenge).await?;
                continue;
            }
            if !resp.status().is_success() {
                return Err(err(format!(
                    "registry returned HTTP {} for {url}",
                    resp.status()
                )));
            }
            return Ok(resp);
        }
        Err(err("registry authentication failed"))
    }

    async fn authenticate(&mut self, challenge: &str) -> Result<(), ScannerError> {
        let (scheme, params) =
            parse_challenge(challenge).ok_or_else(|| err("unparseable auth challenge"))?;
        if scheme == "basic" {
            match &self.creds {
                Some(Credentials::Basic(u, p)) => {
                    use base64::Engine;
                    let b = base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"));
                    self.auth_header = Some(format!("Basic {b}"));
                    return Ok(());
                }
                _ => return Err(err("registry requires basic credentials")),
            }
        }
        if let Some(Credentials::Bearer(t)) = &self.creds {
            self.auth_header = Some(format!("Bearer {t}"));
            return Ok(());
        }
        let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
        let realm = get("realm").ok_or_else(|| err("auth challenge has no realm"))?;
        if !realm.starts_with("https://") {
            return Err(err("refusing a non-HTTPS token realm"));
        }
        let scope =
            get("scope").unwrap_or_else(|| format!("repository:{}:pull", self.image.repository));
        let mut req = self.client.get(&realm).query(&[("scope", scope.as_str())]);
        if let Some(svc) = get("service") {
            req = req.query(&[("service", svc.as_str())]);
        }
        if let Some(Credentials::Basic(u, p)) = &self.creds {
            req = req.basic_auth(u, Some(p));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| err(format!("token request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(err(format!(
                "token endpoint returned HTTP {}",
                resp.status()
            )));
        }
        let v: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| err(format!("token response unreadable: {e}")))?;
        let token = v["token"]
            .as_str()
            .or_else(|| v["access_token"].as_str())
            .ok_or_else(|| err("token response has no token"))?;
        self.auth_header = Some(format!("Bearer {token}"));
        Ok(())
    }

    async fn manifest(&mut self, reference: &str) -> Result<(Vec<u8>, String), ScannerError> {
        let url = format!("{}/manifests/{reference}", self.image.base_url());
        let resp = self.get(&url, Some(MANIFEST_ACCEPT)).await?;
        let ctype = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let body = resp
            .bytes()
            .await
            .map_err(|e| err(format!("manifest read failed: {e}")))?;
        if body.len() > MAX_MANIFEST {
            return Err(err("manifest too large"));
        }
        if let Some(d) = reference.strip_prefix("sha256:") {
            if hex_sha256(&body) != d {
                return Err(err("manifest digest mismatch"));
            }
        }
        Ok((body.to_vec(), ctype))
    }

    async fn blob_to_file(
        &mut self,
        digest: &str,
        dest: &Path,
        max: u64,
    ) -> Result<(), ScannerError> {
        let hex = digest
            .strip_prefix("sha256:")
            .filter(|h| h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or_else(|| err(format!("unsupported digest {digest}")))?;
        let url = format!("{}/blobs/{digest}", self.image.base_url());
        let mut resp = self.get(&url, None).await?;
        let path = dest.join("blobs").join("sha256").join(hex);
        let mut f = std::fs::File::create(&path)?;
        let mut h = Sha256::new();
        let mut n: u64 = 0;
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| err(format!("blob download failed: {e}")))?
        {
            n += chunk.len() as u64;
            if n > max {
                return Err(err(format!("blob {digest} exceeds the {max}-byte cap")));
            }
            h.update(&chunk);
            f.write_all(&chunk)?;
        }
        if hex::encode(h.finalize()) != hex {
            return Err(err(format!("blob {digest} failed digest verification")));
        }
        Ok(())
    }
}

fn hex_sha256(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}

mod hex {
    pub fn encode(b: impl AsRef<[u8]>) -> String {
        b.as_ref().iter().map(|x| format!("{x:02x}")).collect()
    }
}

fn is_index(ctype: &str, v: &serde_json::Value) -> bool {
    ctype.contains("image.index") || ctype.contains("manifest.list") || v["manifests"].is_array()
}

/// Choose a manifest from an index for `os/arch` (skipping attestation
/// manifests, whose platform is unknown/unknown).
pub fn choose_platform(
    index: &serde_json::Value,
    os: &str,
    arch: &str,
) -> Option<(String, String)> {
    let ms = index["manifests"].as_array()?;
    let plat = |m: &serde_json::Value| {
        (
            m["platform"]["os"].as_str().unwrap_or("").to_string(),
            m["platform"]["architecture"]
                .as_str()
                .unwrap_or("")
                .to_string(),
        )
    };
    let pick = ms
        .iter()
        .find(|m| plat(m) == (os.to_string(), arch.to_string()))
        .or_else(|| ms.iter().find(|m| plat(m).0 == os))
        .or_else(|| ms.iter().find(|m| plat(m).0 != "unknown"))?;
    let (o, a) = plat(pick);
    Some((pick["digest"].as_str()?.to_string(), format!("{o}/{a}")))
}

/// Pull `image` into an OCI image-layout directory at `dest`.
pub async fn pull_to_layout(
    image: &ImageRef,
    dest: &Path,
    creds: Option<Credentials>,
    max_blob: u64,
) -> Result<PullResult, ScannerError> {
    std::fs::create_dir_all(dest.join("blobs").join("sha256"))?;
    let client = reqwest::Client::builder()
        .user_agent(concat!("quantawatch-scanner/", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(600))
        .build()
        .map_err(|e| err(format!("http client: {e}")))?;
    let mut s = Session {
        client,
        image: image.clone(),
        creds,
        auth_header: None,
    };
    let (mut body, mut ctype) = s.manifest(&image.reference).await?;
    let mut platform = None;
    let mut v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| err(format!("manifest is not JSON: {e}")))?;
    if is_index(&ctype, &v) {
        let arch = match std::env::consts::ARCH {
            "aarch64" => "arm64",
            _ => "amd64",
        };
        let (digest, plat) = choose_platform(&v, "linux", arch)
            .ok_or_else(|| err("image index has no usable platform manifest"))?;
        platform = Some(plat);
        (body, ctype) = s.manifest(&digest).await?;
        v = serde_json::from_slice(&body).map_err(|e| err(format!("manifest is not JSON: {e}")))?;
    }
    let manifest_digest = format!("sha256:{}", hex_sha256(&body));
    let mhex = &manifest_digest[7..];
    std::fs::write(dest.join("blobs").join("sha256").join(mhex), &body)?;
    let mut blobs: Vec<String> = Vec::new();
    if let Some(c) = v["config"]["digest"].as_str() {
        blobs.push(c.to_string());
    }
    for l in v["layers"].as_array().into_iter().flatten() {
        if let Some(d) = l["digest"].as_str() {
            blobs.push(d.to_string());
        }
    }
    if blobs.is_empty() {
        return Err(err("manifest lists no config or layers"));
    }
    for d in &blobs {
        s.blob_to_file(d, dest, max_blob).await?;
    }
    let media = if ctype.is_empty() {
        "application/vnd.oci.image.manifest.v1+json".to_string()
    } else {
        ctype.split(';').next().unwrap_or("").trim().to_string()
    };
    let index = serde_json::json!({
        "schemaVersion": 2,
        "manifests": [{
            "mediaType": media,
            "digest": manifest_digest,
            "size": body.len(),
            "annotations": {"org.opencontainers.image.ref.name": image.to_string()},
        }]
    });
    std::fs::write(dest.join("index.json"), index.to_string())?;
    std::fs::write(
        dest.join("oci-layout"),
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;
    Ok(PullResult {
        manifest_digest,
        platform,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_references() {
        let r = parse_ref("alpine:3.20").unwrap();
        assert_eq!(
            r,
            ImageRef {
                registry: "docker.io".into(),
                repository: "library/alpine".into(),
                reference: "3.20".into()
            }
        );
        assert_eq!(r.api_host(), "registry-1.docker.io");
        let r = parse_ref("ghcr.io/org/app@sha256:abcd").unwrap();
        assert_eq!(r.registry, "ghcr.io");
        assert_eq!(r.repository, "org/app");
        assert_eq!(r.reference, "sha256:abcd");
        let r = parse_ref("localhost:5000/team/img").unwrap();
        assert_eq!(r.registry, "localhost:5000");
        assert_eq!(r.reference, "latest");
        assert!(r.base_url().starts_with("http://"));
        let r = parse_ref("bitnami/nginx:1.27").unwrap();
        assert_eq!(r.repository, "bitnami/nginx");
        assert!(parse_ref("has space:1").is_none());
        assert!(parse_ref("C:\\images\\x.tar").is_none());
        assert!(parse_ref("UPPER/case").is_none());
    }

    #[test]
    fn parses_auth_challenges() {
        let (s, p) = parse_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/alpine:pull""#,
        )
        .unwrap();
        assert_eq!(s, "bearer");
        assert_eq!(
            p[0],
            ("realm".into(), "https://auth.docker.io/token".into())
        );
        assert_eq!(p[2].1, "repository:library/alpine:pull");
        let (s, p) = parse_challenge(r#"Basic realm="Registry""#).unwrap();
        assert_eq!(s, "basic");
        assert_eq!(p.len(), 1);
    }

    #[test]
    fn picks_platform_and_skips_attestations() {
        let idx = serde_json::json!({"manifests": [
            {"digest": "sha256:att", "platform": {"os": "unknown", "architecture": "unknown"}},
            {"digest": "sha256:arm", "platform": {"os": "linux", "architecture": "arm64"}},
            {"digest": "sha256:amd", "platform": {"os": "linux", "architecture": "amd64"}},
        ]});
        assert_eq!(
            choose_platform(&idx, "linux", "amd64").unwrap(),
            ("sha256:amd".into(), "linux/amd64".into())
        );
        assert_eq!(
            choose_platform(&idx, "linux", "s390x").unwrap().0,
            "sha256:arm"
        );
    }

    #[test]
    fn credentials_never_print() {
        let c = Credentials::from_secret("user:hunter2").unwrap();
        assert!(!format!("{c:?}").contains("hunter2"));
        assert!(matches!(
            Credentials::from_secret("tok").unwrap(),
            Credentials::Bearer(_)
        ));
        assert!(Credentials::from_secret("  ").is_none());
    }
}
