//! Workload identity federation trust rows — R4-06, ADR-0009.
//!
//! This slice is the registration surface only: an administrator writes down which external
//! platform may become which agent. The token exchange that consumes these rows is the next slice.
//! No audit action is appended here yet, deliberately: adding one means editing the §8.1 list and
//! its generated schemas together, and this slice owes neither.

use std::sync::Arc;

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use monaca_types::TypedId as _;

use crate::error::{ApiError, kinds};
use crate::management::{authorize_admin, authorize_admin_read, ts};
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
        "agent_id": row.agent_id.to_string(),
        "grant_id": row.grant_id.to_string(),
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
    let (tenant, _admin) = authorize_admin(&state, &headers).await?;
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
    let agent_id = monaca_types::AgentId::parse(body.agent_id.trim()).map_err(|_| {
        ApiError::problem(kinds::INVALID_REQUEST, "agent_id is not an agent id")
    })?;
    let grant_id = monaca_types::GrantId::parse(body.grant_id.trim()).map_err(|_| {
        ApiError::problem(kinds::INVALID_REQUEST, "grant_id is not a grant id")
    })?;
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

/// `GET /v1/workload-trust` — every trust relationship in the tenant.
#[utoipa::path(get, path = "/v1/workload-trust", tag = "management",
    summary = "List workload identity trust relationships",
    responses((status = 200, description = "The relationships.", body = serde_json::Value)))]
pub async fn list_workload_trust(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_read(&state, &headers).await?;
    let rows = state.store.workload_trusts(&tenant).await?;
    Ok(Json(json!({
        "items": rows.iter().map(trust_json).collect::<Vec<_>>(),
    })))
}
