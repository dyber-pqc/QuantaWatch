//! Hardware upgrade recommendations (tenant-scoped).
//!
//! Joins every hardware fact source — host-agent reports (`hardware` section),
//! Redfish BMC inventory (`server_hardware` assets) and devices an operator
//! declared by hand — and runs the `qw_hardware` engine: per device a verdict
//! (replace / software-upgradable / unknown / no-action) with cited reasons, a
//! replace-before date from refresh timing x CNSA 2.0 deadlines, and
//! vendor-neutral capability requirements. Also serves procurement (RFP)
//! language per device class as Markdown or JSON.
//!
//! Per-device overrides and manual devices are stored in the tenant-keyed
//! settings table under `<tenant>::hardware` (no schema change).

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::{IntoResponse, Response},
    Extension, Json,
};
use chrono::NaiveDate;
use serde::Deserialize;
use serde_json::json;

use qw_hardware::facts::{from_agent_inventory, from_redfish_tags, Device, Facts};
use qw_hardware::{DeviceOverride, Engine, TenantHardware};

use crate::auth::{tenant_of, AuthContext};
use crate::state::AppState;

fn today() -> NaiveDate {
    chrono::Utc::now().date_naive()
}

fn err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(json!({ "error": msg.into() }))).into_response()
}

/// The engine for the configured rules / catalog (a bad rules file is a 500
/// with the validation error, never a silently skipped rule).
fn engine(state: &AppState) -> Result<Engine, String> {
    Engine::from_config(&state.config.hardware).map_err(|e| e.to_string())
}

fn store_key(tenant: &str) -> String {
    format!("{tenant}::hardware")
}

/// Overrides + manual devices for a tenant (empty if never set).
pub fn load_tenant(state: &AppState, tenant: &str) -> TenantHardware {
    state
        .store
        .get_settings(&store_key(tenant))
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default()
}

fn save_tenant(state: &AppState, tenant: &str, data: &TenantHardware) {
    let j = serde_json::to_string(data).unwrap_or_else(|_| "{}".into());
    state.store.put_settings(&store_key(tenant), &j);
}

/// Every device with hardware facts visible to the tenant.
fn devices(state: &AppState, tenant: &str, data: &TenantHardware) -> Vec<Device> {
    let mut out: Vec<Device> = state
        .store
        .list_endpoints(tenant)
        .iter()
        .map(|e| from_agent_inventory(&e.id, &e.hostname, &e.inventory))
        .collect();
    for a in state.store.list_assets(tenant) {
        if a.source == "redfish" && a.kind == "server_hardware" {
            let name = a.id.trim_start_matches("redfish-").to_string();
            out.push(from_redfish_tags(&a.id, &name, &a.address, &a.tags));
        }
    }
    out.extend(data.manual_devices.iter().cloned());
    out
}

/// Every device's assessment for the tenant (empty when the rules cannot be
/// loaded), for consumers outside this API such as the CBOM's interface
/// records.
pub fn assessments(state: &AppState, tenant: &str) -> Vec<qw_hardware::Assessment> {
    let Ok(eng) = engine(state) else {
        return Vec::new();
    };
    let data = load_tenant(state, tenant);
    let now = today();
    devices(state, tenant, &data)
        .iter()
        .map(|d| eng.assess(d, data.overrides.get(&d.id), now))
        .collect()
}

/// GET /api/hardware — every device's verdict, lifecycle and recommendations.
pub async fn list_hardware(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let eng = match engine(&state) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let data = load_tenant(&state, &tenant);
    let now = today();
    let mut assessments: Vec<_> = devices(&state, &tenant, &data)
        .iter()
        .map(|d| eng.assess(d, data.overrides.get(&d.id), now))
        .collect();
    assessments.sort_by(|a, b| {
        a.lifecycle
            .priority
            .cmp(&b.lifecycle.priority)
            .then(b.verdict.rank().cmp(&a.verdict.rank()))
            .then(a.lifecycle.action_by.cmp(&b.lifecycle.action_by))
            .then(a.name.cmp(&b.name))
    });
    let summary = Engine::summarize(&assessments);
    let catalog_warnings = eng
        .catalog
        .as_ref()
        .map(|c| c.unknown_capabilities(&eng.rules))
        .unwrap_or_default();
    Json(json!({
        "devices": assessments,
        "summary": summary,
        "rulesVersion": eng.rules.version,
        "catalogLoaded": eng.catalog.is_some(),
        "catalogUnknownCapabilities": catalog_warnings,
        "classes": eng.rules.device_classes,
        "cnsa2": eng.rules.cnsa2,
        "serviceLifeYears": eng.service_life(),
        "asOf": now,
    }))
    .into_response()
}

/// GET /api/hardware/devices/{id}
pub async fn get_device(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let eng = match engine(&state) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let data = load_tenant(&state, &tenant);
    match devices(&state, &tenant, &data)
        .into_iter()
        .find(|d| d.id == id)
    {
        Some(d) => Json(json!({
            "assessment": eng.assess(&d, data.overrides.get(&id), today()),
            "override": data.overrides.get(&id),
        }))
        .into_response(),
        None => err(StatusCode::NOT_FOUND, "no such device"),
    }
}

/// PUT /api/hardware/devices/{id}/override — lifecycle data / fact corrections.
pub async fn put_override(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
    Json(ov): Json<DeviceOverride>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let eng = match engine(&state) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if let Some(c) = &ov.device_class {
        if eng.rules.class(c).is_none() {
            return err(
                StatusCode::BAD_REQUEST,
                format!("unknown device class '{c}'"),
            );
        }
    }
    if ov
        .service_life_years
        .is_some_and(|y| !(0.0..=50.0).contains(&y))
    {
        return err(StatusCode::BAD_REQUEST, "serviceLifeYears must be 0-50");
    }
    let mut data = load_tenant(&state, &tenant);
    let Some(dev) = devices(&state, &tenant, &data)
        .into_iter()
        .find(|d| d.id == id)
    else {
        return err(StatusCode::NOT_FOUND, "no such device");
    };
    data.overrides.insert(id.clone(), ov);
    save_tenant(&state, &tenant, &data);
    Json(json!({ "assessment": eng.assess(&dev, data.overrides.get(&id), today()) }))
        .into_response()
}

/// DELETE /api/hardware/devices/{id}/override
pub async fn delete_override(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let mut data = load_tenant(&state, &tenant);
    let removed = data.overrides.remove(&id).is_some();
    save_tenant(&state, &tenant, &data);
    Json(json!({ "id": id, "removed": removed })).into_response()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManualDeviceInput {
    #[serde(default)]
    id: Option<String>,
    name: String,
    class: String,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    facts: Facts,
}

/// POST /api/hardware/devices — declare an appliance no agent runs on (HSM,
/// VPN gateway, network device...) with its facts.
pub async fn create_device(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Json(input): Json<ManualDeviceInput>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let eng = match engine(&state) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    if input.name.trim().is_empty() {
        return err(StatusCode::BAD_REQUEST, "name is required");
    }
    if eng.rules.class(&input.class).is_none() {
        return err(
            StatusCode::BAD_REQUEST,
            format!("unknown device class '{}'", input.class),
        );
    }
    let id = input
        .id
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("manual-{}", uuid::Uuid::new_v4()));
    let mut facts = input.facts;
    facts.insert("device.source".into(), json!("manual"));
    let dev = Device {
        id: id.clone(),
        name: input.name.trim().to_string(),
        class: input.class,
        source: "manual".into(),
        address: input.address,
        facts,
    };
    let mut data = load_tenant(&state, &tenant);
    data.manual_devices.retain(|d| d.id != id);
    data.manual_devices.push(dev.clone());
    save_tenant(&state, &tenant, &data);
    (
        StatusCode::CREATED,
        Json(json!({ "assessment": eng.assess(&dev, data.overrides.get(&id), today()) })),
    )
        .into_response()
}

/// DELETE /api/hardware/devices/{id} — only manually declared devices.
pub async fn delete_device(
    State(state): State<AppState>,
    ctx: Option<Extension<AuthContext>>,
    Path(id): Path<String>,
) -> Response {
    let tenant = tenant_of(&ctx);
    let mut data = load_tenant(&state, &tenant);
    let before = data.manual_devices.len();
    data.manual_devices.retain(|d| d.id != id);
    if data.manual_devices.len() == before {
        return err(
            StatusCode::NOT_FOUND,
            "no manually declared device with that id (agent / Redfish devices are removed at their source)",
        );
    }
    data.overrides.remove(&id);
    save_tenant(&state, &tenant, &data);
    Json(json!({ "id": id, "deleted": true })).into_response()
}

/// GET /api/hardware/rules — the active rules, capabilities and timeline (for
/// transparency: every verdict can be traced to a rule and its sources).
pub async fn get_rules(State(state): State<AppState>) -> Response {
    match engine(&state) {
        Ok(e) => Json(json!({
            "rules": e.rules,
            "serviceLifeYears": e.service_life(),
            "custom": state.config.hardware.rules_path.is_some(),
        }))
        .into_response(),
        Err(e) => err(StatusCode::INTERNAL_SERVER_ERROR, e),
    }
}

#[derive(Deserialize)]
pub struct RequirementsQuery {
    class: String,
    #[serde(default)]
    format: Option<String>,
}

/// GET /api/hardware/requirements?class=vpn_gateway&format=md|json
pub async fn requirements(
    State(state): State<AppState>,
    Query(q): Query<RequirementsQuery>,
) -> Response {
    let eng = match engine(&state) {
        Ok(e) => e,
        Err(e) => return err(StatusCode::INTERNAL_SERVER_ERROR, e),
    };
    let doc = match eng.requirements(&q.class, today()) {
        Ok(d) => d,
        Err(e) => return err(StatusCode::BAD_REQUEST, e.to_string()),
    };
    match q.format.as_deref().unwrap_or("json") {
        "md" | "markdown" => (
            [
                (
                    header::CONTENT_TYPE,
                    "text/markdown; charset=utf-8".to_string(),
                ),
                (
                    header::CONTENT_DISPOSITION,
                    format!(
                        "attachment; filename=\"pqc-requirements-{}.md\"",
                        doc.device_class
                    ),
                ),
            ],
            doc.to_markdown(),
        )
            .into_response(),
        "json" => Json(doc).into_response(),
        other => err(
            StatusCode::BAD_REQUEST,
            format!("format must be md or json, not '{other}'"),
        ),
    }
}
