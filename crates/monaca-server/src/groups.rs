//! Organisation groups — R3-03, ADR-0006.
//!
//! CRUD over `groups` plus the two relation sets that make a group mean anything: members and role
//! bindings. The permission effect lives elsewhere — `group_role_scopes` is unioned with
//! `org_role_scopes` at token issuance (`protocol.rs`) — so this module only moves data and validates
//! names. That separation is deliberate: if granting happened here, a second code path would decide
//! effective permissions and the two would drift.
//!
//! Every handler returns `404` for a group that does not exist **in this organisation**, never `403`:
//! a caller that can list groups already knows which ids exist, and distinguishing "not yours" from
//! "not there" would tell a token from one organisation which ids belong to another.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_types::{AccountId, RoleId, TypedId};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{authorize_admin_full, ts};
use crate::state::AppState;

/// The body of `POST /v1/orgs/{org}/groups`.
#[derive(Debug, Deserialize)]
pub struct CreateGroupBody {
    /// Unique within the organisation; 1–80 characters.
    pub name: String,
    /// Optional label shown in the console.
    #[serde(default)]
    pub display_name: String,
}

fn group_json(group: &monaca_store::GroupRow) -> serde_json::Value {
    json!({
        "id": monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
        "name": group.name,
        "display_name": group.display_name,
        "created_at": ts(group.created_at),
    })
}

/// Resolve `{org}` and refuse a caller that is not a full administrator of it.
async fn org_for(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
) -> Result<(monaca_store::TenantRow, monaca_store::OrgRow), ApiError> {
    let (tenant, _admin) = authorize_admin_full(state, headers).await?;
    let org = state.store.org_by_slug(&tenant, slug).await?;
    Ok((tenant, org))
}

/// `GET /v1/orgs/{org}/groups`.
pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let groups = state.store.groups(&tenant, &org).await?;
    let items: Vec<_> = groups.iter().map(group_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /v1/orgs/{org}/groups`.
pub async fn create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<CreateGroupBody>,
) -> Result<Response, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "name must be 1-80 characters",
        ));
    }
    let display_name = body.display_name.trim();
    if display_name.chars().count() > 120 {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "display_name must be at most 120 characters",
        ));
    }
    let group = state
        .store
        .create_group(&tenant, &org, name, display_name)
        .await?;
    Ok((StatusCode::CREATED, Json(group_json(&group))).into_response())
}

/// `DELETE /v1/orgs/{org}/groups/{group}`.
pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    if !state.store.delete_group(&tenant, &org, id).await? {
        return Err(ApiError::not_found("group"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/orgs/{org}/groups/{group}/members`.
pub async fn list_members(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let members = state.store.group_members(&tenant, &org, id).await?;
    let items: Vec<String> = members
        .into_iter()
        .map(|uuid| AccountId::from_uuid(uuid).to_typed_string())
        .collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `PUT /v1/orgs/{org}/groups/{group}/members/{account}`.
///
/// `PUT` rather than `POST` because adding a member is idempotent: the same request twice leaves the
/// group in the same state, which is what a synchronisation job needs.
pub async fn add_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, account)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let account = AccountId::parse(&account)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an account id"))?;
    // The foreign key to `members` is what refuses an account that is not in this organisation; the
    // store maps that to `NotFound` rather than a 500 so the caller learns the truth.
    if !state
        .store
        .add_group_member(&tenant, &org, id, account.uuid())
        .await?
    {
        // Already a member: the request's intent is satisfied, so this is success, not a conflict.
        return Ok(StatusCode::NO_CONTENT);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/orgs/{org}/groups/{group}/members/{account}`.
pub async fn remove_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, account)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let account = AccountId::parse(&account)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an account id"))?;
    if !state
        .store
        .remove_group_member(&tenant, &org, id, account.uuid())
        .await?
    {
        return Err(ApiError::not_found("group membership"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/orgs/{org}/groups/{group}/roles/{role}`.
pub async fn bind_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, role)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let role = RoleId::parse(&role)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a role id"))?;
    state
        .store
        .bind_group_role(&tenant, &org, id, role.uuid())
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/orgs/{org}/groups/{group}/roles/{role}`.
pub async fn unbind_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, role)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let role = RoleId::parse(&role)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a role id"))?;
    if !state
        .store
        .unbind_group_role(&tenant, &org, id, role.uuid())
        .await?
    {
        return Err(ApiError::not_found("group role"));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Parse a `grp_…` id, or say `404` — an unparseable id cannot name a group either.
fn parse_group(raw: &str) -> Result<Uuid, ApiError> {
    monaca_types::GroupId::parse(raw)
        .map(|id| id.uuid())
        .map_err(|_| ApiError::not_found("group"))
}
