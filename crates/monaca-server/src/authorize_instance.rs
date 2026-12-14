//! Instance-level authorization — R5-02, ADR 0015.
//!
//! Three layers, coarse to fine; each may only narrow the one before it:
//!
//! ```text
//! scope      the credential must hold management access at all
//! resource   the instance must belong to a resource this tenant published
//! policy     a Cedar decision over the instance's attributes
//! ```

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family};
use crate::state::AppState;

/// The body of `POST /v1/authorize/instance`.
#[derive(Debug, Deserialize)]
pub struct InstanceAuthorizationBody {
    /// The resource type, e.g. `note`.
    pub resource_type: String,
    /// The action, e.g. `delete`.
    pub action: String,
    /// The instance, as the resource server knows it.
    pub resource_id: String,
    /// The instance's attributes, as the resource server loaded them.
    #[serde(default)]
    pub attributes: Value,
}

/// The body of `PUT /v1/instance-policies`.
#[derive(Debug, Deserialize)]
pub struct UpsertPolicyBody {
    /// The resource type, e.g. `note`.
    pub resource_type: String,
    /// The action, e.g. `delete`.
    pub action: String,
    /// The Cedar policy text.
    pub policy: String,
}

/// `PUT /v1/instance-policies` — register or replace one policy.
pub async fn upsert_instance_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<UpsertPolicyBody>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Policies,
    )
    .await?;
    state
        .store
        .upsert_instance_policy(&tenant, &body.resource_type, &body.action, &body.policy)
        .await?;
    Ok(
        Json(json!({"resource_type": body.resource_type, "action": body.action, "stored": true}))
            .into_response(),
    )
}

/// `DELETE /v1/instance-policies/{resource_type}/{action}`.
pub async fn delete_instance_policy(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((resource_type, action)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Policies,
    )
    .await?;
    let removed = state
        .store
        .delete_instance_policy(&tenant, &resource_type, &action)
        .await?;
    // Removing a policy is not an error when there was none: the state the caller asked for is the
    // state that now holds. What matters is that the *next* decision will be a denial.
    Ok(Json(json!({"removed": removed})).into_response())
}

/// `POST /v1/authorize/instance`.
pub async fn authorize_instance(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<InstanceAuthorizationBody>,
) -> Result<Response, ApiError> {
    // Layer one: the credential must be a management credential. A caller that cannot act on the
    // tenant at all cannot be allowed to act on one of its instances.
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Policies,
    )
    .await?;
    // The principal comes from the credential, never from the body: a request that can name its
    // own principal is a request that can impersonate.
    let principal = if admin.subject.starts_with("cli_") {
        format!("Client::\"{}\"", admin.subject)
    } else {
        format!("Account::\"{}\"", admin.subject)
    };

    // Layer two: the (type, action) pair must have a policy. No policy is a denial, and it is
    // reported as its own layer so an operator knows the knob is missing rather than mis-set.
    let Some(policy_text) = state
        .store
        .instance_policy(&tenant, &body.resource_type, &body.action)
        .await?
    else {
        return Ok(Json(json!({"decision": "deny", "layer": "no_policy"})).into_response());
    };

    // Layer three. Anything the evaluator cannot decide is a denial.
    let request = monaca_policy::InstanceRequest {
        principal,
        action: format!("Action::\"{}\"", body.action),
        resource: format!("{}::\"{}\"", body.resource_type, body.resource_id),
    };
    let decision =
        monaca_policy::evaluate_instance(&policy_text, &request, &body.attributes.to_string());
    Ok(Json(match decision {
        monaca_policy::InstanceDecision::Allow => json!({"decision": "allow", "layer": "policy"}),
        monaca_policy::InstanceDecision::Deny { layer } => {
            json!({"decision": "deny", "layer": layer})
        }
    })
    .into_response())
}
