//! Read-only view of an organization's delegation graph — R6-06.
//!
//! The graph is not stored: it is derived from `agents` (nodes) and `delegations` (edges). A
//! browser needs one shape it can draw, and a verifier needs the same shape it can check, so both
//! read this endpoint rather than each writing their own query.

#![allow(dead_code)]

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};

use monaca_types::TypedId;

use crate::error::ApiError;
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family};
use crate::state::AppState;

/// `GET /v1/orgs/{org}/agents/delegation-graph`.
pub async fn delegation_graph(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Orgs,
    )
    .await?;
    let org = state.store.org_by_slug(&tenant, &org).await?;
    let ctx = org.ctx(&tenant);
    let mut tx = state.store.begin_org(&ctx).await?;
    let nodes = monaca_store::Store::delegation_nodes(&mut tx).await?;
    let edges = monaca_store::Store::delegation_edges(&mut tx).await?;
    // A read must not be able to look like a write.
    tx.rollback().await?;

    // Typed ids, because every other endpoint in this server speaks them: a graph whose nodes carry
    // a different id spelling from the agent it names is a graph a caller has to translate.
    let nodes: Vec<Value> = nodes
        .into_iter()
        .map(|(id, name, state)| {
            json!({
                "id": monaca_types::AgentId::from_uuid(id).to_typed_string(),
                "name": name,
                "state": state,
            })
        })
        .collect();
    let edges: Vec<Value> = edges
        .into_iter()
        .map(|(parent, child, grant, scopes)| {
            json!({
                // `null` is the root edge: the account delegated straight to the agent.
                "from": parent.map(|id| monaca_types::AgentId::from_uuid(id).to_typed_string()),
                "to": monaca_types::AgentId::from_uuid(child).to_typed_string(),
                "grant_id": monaca_types::GrantId::from_uuid(grant).to_typed_string(),
                "scopes": scopes,
            })
        })
        .collect();
    Ok(Json(json!({"nodes": nodes, "edges": edges})).into_response())
}
