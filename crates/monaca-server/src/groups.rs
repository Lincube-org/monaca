//! Organisation groups — R3-03, ADR-0006.
//!
//! CRUD over `groups` plus the two relation sets that make a group mean anything: members and role
//! bindings. The permission effect lives elsewhere — `group_role_scopes` is unioned with
//! `org_role_scopes` at token issuance (`protocol.rs`) — so this module only moves data and validates
//! names. That separation is deliberate: if granting happened here, a second code path would decide
//! effective permissions and the two would drift.
//!
//! Every handler answers `404` for a group that does not exist **in this organisation**, never `403`:
//! a caller that can list groups already knows which ids exist, and distinguishing "not yours" from
//! "not there" would tell a token from one organisation which ids belong to another.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_types::{AccountId, GroupId, RoleId, TypedId};
use serde::Deserialize;
use serde_json::json;
use utoipa::ToSchema;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
use crate::state::AppState;

/// One group as the API renders it — also the OpenAPI response schema (R8-09 floor).
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct GroupView {
    /// `grp_…` id.
    pub id: String,
    /// Unique within the organisation.
    pub name: String,
    /// Label shown in the console; empty when unset.
    pub display_name: String,
    /// RFC 3339 creation time.
    pub created_at: String,
}

/// `{"items":[…],"next":null}` — the list envelope every collection uses.
#[derive(Debug, serde::Serialize, ToSchema)]
pub struct GroupList {
    /// The groups in this organisation.
    pub items: Vec<GroupView>,
    /// Always `null`: groups are not paginated yet.
    pub next: Option<String>,
}

/// The body of `POST /v1/orgs/{org}/groups`.
#[derive(Debug, Deserialize, ToSchema)]
pub struct CreateGroupBody {
    /// Unique within the organisation; 1–80 characters.
    pub name: String,
    /// Optional label shown in the console.
    #[serde(default)]
    pub display_name: String,
}

fn group_view(group: &monaca_store::GroupRow) -> GroupView {
    GroupView {
        id: GroupId::from_uuid(group.id).to_typed_string(),
        name: group.name.clone(),
        display_name: group.display_name.clone(),
        created_at: ts(group.created_at),
    }
}

/// Resolve `{org}` and return the administrator too, for the handlers that audit.
async fn org_for_admin(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
) -> Result<
    (
        monaca_store::TenantRow,
        monaca_store::OrgRow,
        crate::management::AdminPrincipal,
    ),
    ApiError,
> {
    let (tenant, admin) = authorize_admin_family(
        state,
        headers,
        ManagementAccess::Full,
        ManagementFamily::Orgs,
    )
    .await?;
    let org = state.store.org_by_slug(&tenant, slug).await?;
    Ok((tenant, org, admin))
}

/// Emit one group audit event. A failed append must not fail the request — the change already
/// happened, and refusing it after the fact would leave the caller believing a completed write
/// failed.
async fn audit_group(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    org: &monaca_store::OrgRow,
    admin: &crate::management::AdminPrincipal,
    action: &str,
    payload: serde_json::Value,
) {
    let event = monaca_audit::AuditEvent {
        id: monaca_types::EventId::new(),
        at: state.now(),
        action: action.to_owned(),
        actor_chain: vec![admin.actor()],
        subject: monaca_audit::AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: monaca_audit::AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload,
    };
    if let Err(err) = state.audit_org(&org.ctx(tenant), &event).await {
        tracing::warn!(%err, %action, "could not append a group audit event");
    }
}

/// Resolve `{org}` and refuse a caller that is not a full administrator of it.
async fn org_for(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
) -> Result<(monaca_store::TenantRow, monaca_store::OrgRow), ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        state,
        headers,
        ManagementAccess::Full,
        ManagementFamily::Orgs,
    )
    .await?;
    let org = state.store.org_by_slug(&tenant, slug).await?;
    Ok((tenant, org))
}

/// `GET /v1/orgs/{org}/groups`.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org}/groups",
    tag = "groups",
    summary = "List the groups of an organisation",
    responses((status = 200, description = "Every group in the organisation.", body = GroupList))
)]
pub async fn list_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
) -> Result<Json<GroupList>, ApiError> {
    let (tenant, org) = org_for(&state, &headers, &slug).await?;
    let groups = state.store.groups(&tenant, &org).await?;
    Ok(Json(GroupList {
        items: groups.iter().map(group_view).collect(),
        next: None,
    }))
}

/// `POST /v1/orgs/{org}/groups`.
#[utoipa::path(
    post,
    path = "/v1/orgs/{org}/groups",
    tag = "groups",
    summary = "Create a group in an organisation",
    request_body = CreateGroupBody,
    responses((status = 201, description = "The group that was created.", body = GroupView))
)]
pub async fn create_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<CreateGroupBody>,
) -> Result<Response, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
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
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.created",
        json!({ "name": group.name, "display_name": group.display_name }),
    )
    .await;
    Ok((StatusCode::CREATED, Json(group_view(&group))).into_response())
}

/// `DELETE /v1/orgs/{org}/groups/{group}`.
#[utoipa::path(
    delete,
    path = "/v1/orgs/{org}/groups/{group}",
    tag = "groups",
    summary = "Delete a group",
    responses((status = 204, description = "The group and its bindings are gone."))
)]
pub async fn delete_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group)): Path<(String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    if !state.store.delete_group(&tenant, &org, id).await? {
        return Err(ApiError::not_found("group"));
    }
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.deleted",
        json!({ "group_id": group }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/orgs/{org}/groups/{group}/members`.
#[utoipa::path(
    get,
    path = "/v1/orgs/{org}/groups/{group}/members",
    tag = "groups",
    summary = "List the members of a group",
    responses((status = 200, description = "Account ids in the group.", body = GroupList))
)]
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
#[utoipa::path(
    put,
    path = "/v1/orgs/{org}/groups/{group}/members/{account}",
    tag = "groups",
    summary = "Add an account to a group",
    responses((status = 204, description = "The account is in the group."))
)]
pub async fn add_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, account)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let account = AccountId::parse(&account)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an account id"))?;
    // The foreign key to `members` is what refuses an account that is not in this organisation.
    // Already-a-member is success, not a conflict: the request's intent is satisfied either way.
    state
        .store
        .add_group_member(&tenant, &org, id, account.uuid())
        .await?;
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.member.added",
        json!({ "group_id": group, "account_id": account.to_typed_string() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/orgs/{org}/groups/{group}/members/{account}`.
#[utoipa::path(
    delete,
    path = "/v1/orgs/{org}/groups/{group}/members/{account}",
    tag = "groups",
    summary = "Remove an account from a group",
    responses((status = 204, description = "The account is no longer in the group."))
)]
pub async fn remove_member(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, account)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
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
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.member.removed",
        json!({ "group_id": group, "account_id": account.to_typed_string() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /v1/orgs/{org}/groups/{group}/roles/{role}`.
#[utoipa::path(
    put,
    path = "/v1/orgs/{org}/groups/{group}/roles/{role}",
    tag = "groups",
    summary = "Bind a role to a group",
    responses((status = 204, description = "The role is bound to the group."))
)]
pub async fn bind_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, role)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
    let id = parse_group(&group)?;
    let role = RoleId::parse(&role)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a role id"))?;
    state
        .store
        .bind_group_role(&tenant, &org, id, role.uuid())
        .await?;
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.role.bound",
        json!({ "group_id": group, "role_id": role.to_typed_string() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /v1/orgs/{org}/groups/{group}/roles/{role}`.
#[utoipa::path(
    delete,
    path = "/v1/orgs/{org}/groups/{group}/roles/{role}",
    tag = "groups",
    summary = "Unbind a role from a group",
    responses((status = 204, description = "The role is no longer bound."))
)]
pub async fn unbind_role(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, group, role)): Path<(String, String, String)>,
) -> Result<StatusCode, ApiError> {
    let (tenant, org, admin) = org_for_admin(&state, &headers, &slug).await?;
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
    audit_group(
        &state,
        &tenant,
        &org,
        &admin,
        "group.role.unbound",
        json!({ "group_id": group, "role_id": role.to_typed_string() }),
    )
    .await;
    Ok(StatusCode::NO_CONTENT)
}

/// Parse a `grp_…` id, or say `404` — an unparseable id cannot name a group either.
fn parse_group(raw: &str) -> Result<Uuid, ApiError> {
    GroupId::parse(raw)
        .map(|id| id.uuid())
        .map_err(|_| ApiError::not_found("group"))
}
