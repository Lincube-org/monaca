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

use crate::error::ApiError;
use crate::management::authorize_admin_read;
use crate::state::AppState;

/// `GET /v1/orgs/{org}/agents/delegation-graph`.
pub async fn delegation_graph(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(org): Path<String>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_read(&state, &headers).await?;
    let org = state.store.org_by_slug(&tenant, &org).await?;
    let ctx = org.ctx(&tenant);
    let mut tx = state.store.begin_org(&ctx).await?;
    let nodes = monaca_store::Store::delegation_nodes(&mut tx).await?;
    let edges = monaca_store::Store::delegation_edges(&mut tx).await?;
    // A read must not be able to look like a write.
    tx.rollback().await?;

    let nodes: Vec<Value> = nodes
        .into_iter()
        .map(|(id, name, state)| json!({"id": id, "name": name, "state": state}))
        .collect();
    let edges: Vec<Value> = edges
        .into_iter()
        .map(|(parent, child, grant, scopes)| {
            json!({
                "from": parent,
                "to": child,
                "grant_id": grant,
                "scopes": scopes,
            })
        })
        .collect();
    Ok(Json(json!({"nodes": nodes, "edges": edges})).into_response())
}
