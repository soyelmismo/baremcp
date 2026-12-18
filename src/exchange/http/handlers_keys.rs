use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::json;

use super::ExchangeHttpState;
use super::security::{check_api_access, err_response, is_admin_caller};

fn forbidden_admin_only() -> Response {
    (
        StatusCode::FORBIDDEN,
        Json(json!({
            "error": "admin authentication required to manage agent keys"
        })),
    )
        .into_response()
}

pub(super) async fn list_keys_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if !is_admin_caller(&auth) {
        return forbidden_admin_only();
    }
    let keys = state.hub.list_agent_keys();
    Json(json!({ "keys": keys })).into_response()
}

#[derive(Deserialize)]
pub(super) struct CreateKeyBody {
    #[serde(default)]
    label: String,
    #[serde(default)]
    scopes: Vec<String>,
}

pub(super) async fn create_key_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Json(body): Json<CreateKeyBody>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if !is_admin_caller(&auth) {
        return forbidden_admin_only();
    }
    match state.hub.create_agent_key(&body.label, &body.scopes) {
        Ok((record, token)) => (
            StatusCode::CREATED,
            Json(json!({
                "key": record.to_view(Vec::new()),
                "token": token,
            })),
        )
            .into_response(),
        Err(err) => err_response(err),
    }
}

pub(super) async fn revoke_key_handler(
    State(state): State<Arc<ExchangeHttpState>>,
    headers: HeaderMap,
    uri: Uri,
    Path(key_id): Path<String>,
) -> Response {
    let auth = match check_api_access(&state, &headers, &uri) {
        Ok(a) => a,
        Err(rej) => return rej.into_response(),
    };
    if !is_admin_caller(&auth) {
        return forbidden_admin_only();
    }
    match state.hub.revoke_agent_key(&key_id) {
        Ok((record, kicked_nicks)) => Json(json!({
            "key": record.to_view(Vec::new()),
            "kicked_nicks": kicked_nicks,
        }))
        .into_response(),
        Err(err) => err_response(err),
    }
}
