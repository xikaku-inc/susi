//! Production records: what happened to each device on the production line.
//!
//! Stations upload one event per step (programming, calibration, ...) with
//! `POST /api/v1/production/events`. An event carries a station-minted
//! `record_id`, so a station can replay its offline queue safely. Uploading
//! and reading need the `production` role or an admin; deleting is admin-only.

use crate::*;
use susi_core::db::{NewProductionEvent, PRODUCTION_RESULTS, ROLE_PRODUCTION};

const MAX_BATCH: usize = 100;
const MAX_RECORD_BYTES: usize = 1024 * 1024;

#[derive(Deserialize)]
pub(crate) struct UploadRequest {
    events: Vec<serde_json::Value>,
}

#[derive(Deserialize)]
struct EventIn {
    record_id: String,
    #[serde(default)]
    uid: String,
    #[serde(default)]
    serial: String,
    #[serde(default)]
    model: String,
    step: String,
    result: String,
    #[serde(default)]
    station: String,
    #[serde(default)]
    operator: String,
    #[serde(default)]
    firmware_sha256: String,
    occurred_at: String,
    #[serde(default)]
    record: serde_json::Value,
}

#[derive(Deserialize)]
pub(crate) struct UnitsQuery {
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<i64>,
    #[serde(default)]
    tz_offset_minutes: Option<i64>,
}

fn is_id(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn parse_event(v: serde_json::Value) -> Result<NewProductionEvent, String> {
    let e: EventIn = serde_json::from_value(v).map_err(|e| e.to_string())?;
    if !is_id(&e.record_id, 64) {
        return Err("record_id must be 1-64 characters of A-Z, a-z, 0-9, '-', '_' or '.'".into());
    }
    if !e.uid.is_empty() && !is_id(&e.uid, 64) {
        return Err("uid has invalid characters".into());
    }
    if !is_id(&e.step, 32) {
        return Err("step must be 1-32 characters of A-Z, a-z, 0-9, '-', '_' or '.'".into());
    }
    if !PRODUCTION_RESULTS.contains(&e.result.as_str()) {
        return Err("result must be PASS, FAIL or REFUSED".into());
    }
    if [&e.serial, &e.model, &e.station, &e.operator, &e.firmware_sha256].iter().any(|s| s.len() > 128) {
        return Err("serial, model, station, operator and firmware_sha256 are limited to 128 bytes".into());
    }
    let occurred_at = chrono::DateTime::parse_from_rfc3339(&e.occurred_at)
        .map_err(|_| "occurred_at must be an RFC 3339 timestamp".to_string())?
        .with_timezone(&Utc);
    if e.record.to_string().len() > MAX_RECORD_BYTES {
        return Err("record is too large (max 1 MiB)".into());
    }
    Ok(NewProductionEvent {
        record_id: e.record_id,
        uid: e.uid,
        serial: e.serial.trim().to_string(),
        model: e.model.trim().to_string(),
        step: e.step,
        result: e.result,
        station: e.station.trim().to_string(),
        operator: e.operator.trim().to_string(),
        firmware_sha256: e.firmware_sha256,
        occurred_at,
        record: e.record,
    })
}

/// The gate for production uploads and restricted downloads: the `production`
/// role, or a full admin.
pub(crate) fn require_production(
    state: &AppState,
    principal: &Principal,
) -> Result<(), (StatusCode, Json<ErrorResponse>)> {
    let role = state.db.lock().get_user_role(&principal.username).unwrap_or_default();
    if role == ROLE_PRODUCTION {
        return require_password_changed(state, principal);
    }
    require_admin_full(state, principal)
}

/// Store a batch. Each event is answered on its own - `accepted`, `duplicate`
/// or `rejected` with the reason - so one bad record never blocks a queue.
pub(crate) async fn handle_upload_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UploadRequest>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_production(&state, &principal)?;
    if req.events.is_empty() || req.events.len() > MAX_BATCH {
        return Err(error_response(StatusCode::BAD_REQUEST, "A batch holds 1-100 events"));
    }

    let mut results = Vec::with_capacity(req.events.len());
    let mut valid = Vec::new();
    for v in req.events {
        let record_id = v.get("record_id").and_then(|r| r.as_str()).unwrap_or("").to_string();
        match parse_event(v) {
            Ok(ev) => {
                results.push(serde_json::json!({ "record_id": record_id, "status": "accepted" }));
                valid.push((results.len() - 1, ev));
            }
            Err(error) => {
                results.push(serde_json::json!({ "record_id": record_id, "status": "rejected", "error": error }));
            }
        }
    }

    let (slots, events): (Vec<usize>, Vec<NewProductionEvent>) = valid.into_iter().unzip();
    let stored = state
        .db
        .lock()
        .insert_production_events(&events, &principal.username)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    for (slot, stored) in slots.into_iter().zip(stored) {
        if !stored {
            results[slot]["status"] = "duplicate".into();
        }
    }
    Ok(Json(serde_json::json!({ "results": results })))
}

pub(crate) async fn handle_list_units(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<UnitsQuery>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_production(&state, &principal)?;
    let query = q.q.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let tz = q.tz_offset_minutes.unwrap_or(0).clamp(-14 * 60, 14 * 60);
    let db = state.db.lock();
    let units = db
        .list_production_units(query, limit)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    let daily = db
        .production_daily_counts(14, tz)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "units": units, "daily": daily })))
}

pub(crate) async fn handle_get_unit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(uid): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_production(&state, &principal)?;
    let db = state.db.lock();
    let unit = db
        .get_production_unit(&uid)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?
        .ok_or_else(|| error_response(StatusCode::NOT_FOUND, "Unit not found"))?;
    let events = db
        .list_production_events(&uid)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    Ok(Json(serde_json::json!({ "unit": unit, "events": events })))
}

/// Remove a unit together with its events.
pub(crate) async fn handle_delete_unit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(uid): Path<String>,
) -> Result<StatusCode, (StatusCode, Json<ErrorResponse>)> {
    let principal = validate_principal(&headers, &state)?;
    require_admin_full(&state, &principal)?;
    let deleted = state
        .db
        .lock()
        .delete_production_unit(&uid)
        .map_err(|e| error_response(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;
    if !deleted {
        return Err(error_response(StatusCode::NOT_FOUND, "Unit not found"));
    }
    audit(&state, &principal.username, "production.unit_delete", &uid, "");
    Ok(StatusCode::NO_CONTENT)
}
