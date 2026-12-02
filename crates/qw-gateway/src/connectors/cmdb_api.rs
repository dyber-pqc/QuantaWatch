//! Business-context API (RBAC resource `context`).
//!
//! - `GET    /api/context/cmdb`         CMDB sources for the tenant + match stats
//! - `POST   /api/context/cmdb`         upload a CSV / JSON CMDB or architecture
//!   export. Query: `name` (source name, default `upload`), `format`
//!   (`csv` | `json`, else detected), `map` (field overrides,
//!   `owner=Support Group;application=App|Service`), `max_depth`.
//! - `POST   /api/context/cmdb/sync`    pull the configured `cmdb` connectors now
//! - `GET    /api/context/cmdb/{name}`  one source's CIs
//! - `DELETE /api/context/cmdb/{name}`  forget a source
//! - `GET    /api/context/assets`       the merged business context (config +
//!   CMDB) with provenance, and how each inventory asset was matched
//!
//! Uploads are tenant-scoped and stored in the settings table
//! (`<tenant>::cmdb`), so no schema change.

use axum::{
    body::Body,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{IntoResponse, Response},
    Extension, Json,
};
use futures_util::StreamExt;
use serde::Deserialize;
use serde_json::json;

use super::cmdb::{self, FieldMap};
use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

/// Largest accepted upload.
pub const MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 64
        && n.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
}

#[derive(Debug, Default, Deserialize)]
pub struct UploadParams {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    map: Option<String>,
    #[serde(default)]
    max_depth: Option<usize>,
}

pub async fn upload(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<UploadParams>,
    body: Body,
) -> Response {
    let tenant = tenant_of(&ctx);
    let name = q.name.unwrap_or_else(|| "upload".into());
    if !valid_name(&name) {
        return err(
            StatusCode::BAD_REQUEST,
            "name must be 1-64 characters of [A-Za-z0-9._-]",
        );
    }
    // A configured connector owns its name; an upload can't overwrite it.
    if state
        .config
        .connectors
        .iter()
        .any(|c| c.connector_type == "cmdb" && c.name == name)
    {
        return err(
            StatusCode::CONFLICT,
            format!("'{name}' is a configured cmdb connector; upload under another name"),
        );
    }
    let map = match FieldMap::generic().with_spec(q.map.as_deref().unwrap_or("")) {
        Ok(m) => m,
        Err(e) => return err(StatusCode::BAD_REQUEST, e),
    };

    let mut buf: Vec<u8> = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(b) => {
                if buf.len() + b.len() > MAX_UPLOAD_BYTES {
                    return err(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!("upload exceeds {MAX_UPLOAD_BYTES} bytes"),
                    );
                }
                buf.extend_from_slice(&b);
            }
            Err(e) => {
                return err(
                    StatusCode::BAD_REQUEST,
                    format!("reading upload failed: {e}"),
                )
            }
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let snap = match cmdb::snapshot_from_text(
        &name,
        "upload",
        &text,
        q.format.as_deref(),
        &map,
        q.max_depth.unwrap_or(4).clamp(1, 10),
    ) {
        Ok(s) => s,
        Err(e) => return err(StatusCode::UNPROCESSABLE_ENTITY, e),
    };
    let summary = json!({
        "name": snap.name,
        "kind": snap.kind,
        "cis": snap.cis.len(),
        "relationships": snap.relationships,
        "warnings": snap.warnings,
    });
    cmdb::put_snapshot(&state, &tenant, snap);
    let merged = cmdb::merged_context(&state, &tenant);
    let matched = merged
        .matches
        .iter()
        .filter(|m| m.source == format!("cmdb:{name}"))
        .count();
    let mut body = summary;
    body["matchedAssets"] = json!(matched);
    body["unmatchedInventory"] = json!(merged.unmatched_inventory);
    Json(body).into_response()
}

pub async fn list_sources(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let merged = cmdb::merged_context(&state, &tenant);
    let sources: Vec<_> = cmdb::snapshots(&state, &tenant)
        .into_iter()
        .map(|s| {
            let prov = s.provenance();
            json!({
                "name": s.name,
                "kind": s.kind,
                "origin": s.origin,
                "importedAt": s.imported_at,
                "cis": s.cis.len(),
                "cisWithContext": s.cis.iter().filter(|c| c.has_context()).count(),
                "relationships": s.relationships,
                "warnings": s.warnings,
                "matchedAssets": merged.matches.iter().filter(|m| m.source == prov).count(),
            })
        })
        .collect();
    let configured: Vec<_> = state
        .config
        .connectors
        .iter()
        .filter(|c| c.connector_type == "cmdb")
        .map(|c| {
            json!({
                "name": c.name,
                "format": cmdb::source_format(c),
                "skippedAirGapped": state.config.air_gapped && !cmdb::allowed_air_gapped(c),
            })
        })
        .collect();
    Json(json!({
        "sources": sources,
        "configured": configured,
        "matchedAssets": merged.matches.len(),
        "unmatchedInventory": merged.unmatched_inventory,
        "precedence": "assets: config > cmdb connectors (config order) > uploads (by name)",
    }))
    .into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct CiParams {
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

pub async fn get_source(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(name): Path<String>,
    Query(q): Query<CiParams>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let Some(s) = cmdb::snapshots(&state, &tenant)
        .into_iter()
        .find(|s| s.name == name)
    else {
        return err(StatusCode::NOT_FOUND, format!("no CMDB source '{name}'"));
    };
    let limit = q.limit.unwrap_or(500).min(5000);
    let offset = q.offset.unwrap_or(0);
    Json(json!({
        "name": s.name,
        "kind": s.kind,
        "origin": s.origin,
        "importedAt": s.imported_at,
        "total": s.cis.len(),
        "cis": s.cis.iter().skip(offset).take(limit).collect::<Vec<_>>(),
    }))
    .into_response()
}

pub async fn delete_source(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(name): Path<String>,
) -> Response {
    let tenant = tenant_of(&ctx);
    if cmdb::delete_snapshot(&state, &tenant, &name) {
        Json(json!({ "deleted": name })).into_response()
    } else {
        err(StatusCode::NOT_FOUND, format!("no CMDB source '{name}'"))
    }
}

pub async fn sync_now(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let mut results = Vec::new();
    for c in state
        .config
        .connectors
        .iter()
        .filter(|c| c.connector_type == "cmdb" && super::applies_to_tenant(c, &tenant))
    {
        let r = cmdb::run(&state, &tenant, c).await;
        results.push(match r {
            Ok(n) => json!({ "name": c.name, "ok": true, "cis": n }),
            Err(e) => json!({ "name": c.name, "ok": false, "error": e }),
        });
    }
    Json(json!({ "connectors": results })).into_response()
}

#[derive(Debug, Default, Deserialize)]
pub struct AssetsParams {
    /// Only entries from this provenance (`config`, `cmdb:<name>`, …).
    #[serde(default)]
    source: Option<String>,
}

pub async fn merged_assets(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Query(q): Query<AssetsParams>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let mut merged = cmdb::merged_context(&state, &tenant);
    if let Some(src) = q.source.as_deref() {
        merged
            .assets
            .retain(|a| a.source.as_deref().is_some_and(|s| s.contains(src)));
        merged.matches.retain(|m| m.source == src);
    }
    Json(json!({
        "assets": merged.assets.iter().map(|a| json!({
            "id": a.id,
            "kind": a.kind,
            "address": a.address,
            "source": a.source,
            "context": a.business_context(),
            "tags": a.tags,
        })).collect::<Vec<_>>(),
        "matches": merged.matches,
        "unmatchedInventory": merged.unmatched_inventory,
    }))
    .into_response()
}
