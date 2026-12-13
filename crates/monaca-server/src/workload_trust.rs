//! Workload identity federation trust rows — R4-06, ADR-0009.
//!
//! This slice is the registration surface only: an administrator writes down which external
//! platform may become which agent. The token exchange that consumes these rows is the next slice.
//! Registration and revocation append nothing; **revocation does** (`workload_trust.deleted`),
//! because withdrawing a credential path is exactly the kind of change an audit trail exists for.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_types::{AgentId, EventId, GrantId, TypedId as _};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{
    AdminPrincipal, ManagementAccess, ManagementFamily, authorize_admin_family, ts,
};
use crate::state::AppState;

/// The body of `POST /v1/workload-trust` (ADR-0009 §1).
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateWorkloadTrustBody {
    /// The exact `iss` the platform stamps.
    pub issuer: String,
    /// Where the platform publishes its signing keys.
    pub jwks_uri: String,
    /// The `aud` this deployment expects.
    pub audience: String,
    /// The `agt_…` id of the agent this relationship impersonates.
    pub agent_id: String,
    /// The `grnt_…` whose permissions a token minted through this relationship carries.
    pub grant_id: String,
    /// Whether the relationship may authenticate anyone yet; omitted means enabled.
    pub enabled: Option<bool>,
}

fn trust_json(row: &monaca_store::WorkloadTrustRow) -> Value {
    json!({
        "id": row.id.to_string(),
        "issuer": row.issuer,
        "jwks_uri": row.jwks_uri,
        "audience": row.audience,
        // Typed ids, like every other management route: the create body takes `agt_…`/`grt_…`, and
        // answering with bare UUIDs made the console show two different spellings of the same thing.
        "agent_id": AgentId::from_uuid(row.agent_id).to_typed_string(),
        "grant_id": GrantId::from_uuid(row.grant_id).to_typed_string(),
        "enabled": row.enabled,
        "created_at": ts(row.created_at),
    })
}

/// `POST /v1/workload-trust` — register an external platform as one agent.
#[utoipa::path(post, path = "/v1/workload-trust", tag = "management",
    summary = "Register a workload identity trust relationship",
    request_body = CreateWorkloadTrustBody,
    responses(
        (status = 201, description = "The trust relationship.", body = serde_json::Value),
        (status = 400, description = "The issuer, JWKS URI, audience or agent id is invalid."),
    ))]
pub async fn create_workload_trust(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateWorkloadTrustBody>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::WorkloadTrust,
    )
    .await?;
    let issuer = body.issuer.trim();
    // An absolute http(s) URL: the administrator chose it, and a local or in-cluster issuer is a
    // legitimate test and staging target. Production issuers are https by policy, not by this check.
    if !monaca_oidc::is_absolute_http_url(issuer) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "issuer must be an absolute http(s) URL",
        ));
    }
    let jwks_uri = body.jwks_uri.trim();
    if !monaca_oidc::is_absolute_http_url(jwks_uri) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "jwks_uri must be an absolute http(s) URL",
        ));
    }
    let audience = body.audience.trim();
    if audience.is_empty() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "audience must not be empty",
        ));
    }
    // Typed ids: the management API hands these out as `agt_…`/`grt_…`, so the registration has
    // to accept that form rather than a bare uuid a caller would have to strip itself.
    let agent_id = monaca_types::AgentId::parse(body.agent_id.trim())
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "agent_id is not an agent id"))?;
    let grant_id = monaca_types::GrantId::parse(body.grant_id.trim())
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "grant_id is not a grant id"))?;
    let row = state
        .store
        .insert_workload_trust(
            &tenant,
            monaca_store::NewWorkloadTrust {
                issuer,
                jwks_uri,
                audience,
                agent_id: agent_id.uuid(),
                grant_id: grant_id.uuid(),
                enabled: body.enabled.unwrap_or(true),
            },
        )
        .await
        .map_err(|err| {
            // The schema's UNIQUE (issuer, audience) is the authority on duplicates, so the
            // constraint name is what distinguishes "already registered" from a real failure.
            let text = err.to_string();
            if text.contains("workload_trust_issuer_audience_key") || text.contains("duplicate key")
            {
                ApiError::problem(
                    kinds::STATE_CONFLICT,
                    "this issuer and audience are already registered",
                )
            } else {
                ApiError::internal(format!("workload trust: {text}"))
            }
        })?;
    Ok((StatusCode::CREATED, Json(trust_json(&row))).into_response())
}

/// Append the audit entry for a revocation.
///
/// Withdrawing a credential path is the change an audit trail exists for, so the row id goes in the
/// payload and the tenant is the subject — the same shape the custom-domain routes use.
async fn audit_revocation(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    admin: &AdminPrincipal,
    id: &str,
) {
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "workload_trust.deleted".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: Some(tenant.tenant_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "workload_trust_id": id }),
    };
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, "could not append the workload-trust audit event");
    }
}

/// `DELETE /v1/workload-trust/{id}` — revoke a trust relationship.
///
/// The store could already remove the row; nothing exposed it, which left a relationship permanent
/// once created. That is the wrong default for a credential path: when a repository is compromised or
/// a platform relationship ends, the trust has to be withdrawable without editing the database.
#[utoipa::path(delete, path = "/v1/workload-trust/{id}", tag = "management",
    summary = "Revoke a workload identity trust relationship",
    params(("id" = String, Path, description = "The trust relationship id.")),
    responses(
        (status = 204, description = "The relationship is gone."),
        (status = 404, description = "No such relationship in this tenant.")
    ))]
pub async fn delete_workload_trust(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(raw_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::WorkloadTrust,
    )
    .await?;
    let id = Uuid::parse_str(&raw_id)
        .map_err(|_| ApiError::problem(kinds::NOT_FOUND, "no such trust relationship"))?;
    if !state.store.delete_workload_trust(&tenant, id).await? {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no such trust relationship",
        ));
    }
    audit_revocation(&state, &tenant, &admin, &raw_id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/workload-trust` — every trust relationship in the tenant.
#[utoipa::path(get, path = "/v1/workload-trust", tag = "management",
    summary = "List workload identity trust relationships",
    responses((status = 200, description = "The relationships.", body = serde_json::Value)))]
pub async fn list_workload_trust(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::WorkloadTrust,
    )
    .await?;
    let rows = state.store.workload_trusts(&tenant).await?;
    Ok(Json(json!({
        "items": rows.iter().map(trust_json).collect::<Vec<_>>(),
    })))
}
