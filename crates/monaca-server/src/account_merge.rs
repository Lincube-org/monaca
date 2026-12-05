//! Account merge — R3-06, ADR 0016.
//!
//! Order matters and is chosen for recoverability: the org rows move **first**, the tenant rows
//! and the deletion of the absorbed account **last**. If a step fails, the absorbed account still
//! exists and the operation can be retried; the reverse order would leave rows pointing at an
//! account that no longer exists.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Response};
use monaca_store::MergeRefusal;
use monaca_types::{AccountId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{ApiError, kinds};
use crate::management::{authorize_admin, ts};
use crate::state::AppState;

/// The body of `POST /v1/accounts/{account}/merge`.
#[derive(Debug, Deserialize)]
pub struct MergeAccountBody {
    /// The account to absorb; it does not survive.
    pub absorbed: String,
}

/// `POST /v1/accounts/{account}/merge`.
pub async fn merge_account(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(account): Path<String>,
    Json(body): Json<MergeAccountBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin(&state, &headers).await?;
    let survivor = AccountId::parse(&account)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "invalid survivor account id"))?;
    let absorbed = AccountId::parse(&body.absorbed)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "invalid absorbed account id"))?;

    // Org rows first: every organization the tenant has, cheapest-to-retry step first.
    let orgs = state.store.orgs(&tenant).await?;
    for org in &orgs {
        let ctx = org.ctx(&tenant);
        let mut tx = state.store.begin_org(&ctx).await?;
        monaca_store::Store::merge_account_in_org(&mut tx, survivor.uuid(), absorbed.uuid())
            .await?;
        tx.commit().await?;
    }

    // Then the tenant rows, and the deletion of the absorbed account.
    match state
        .store
        .merge_accounts(&tenant, survivor.uuid(), absorbed.uuid())
        .await?
    {
        Ok(()) => {}
        Err(MergeRefusal::WouldEscalate) => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "the absorbed account is a tenant administrator and the survivor is not; a merge \
                 must not hand over administrator rights as a side effect",
            ));
        }
        Err(MergeRefusal::IdentifierCollision(which)) => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("the absorbed account has an identifier the survivor already has: {which}"),
            ));
        }
        Err(MergeRefusal::UnknownAccount) => {
            return Err(ApiError::problem(kinds::INVALID_REQUEST, "unknown account"));
        }
    }

    let _ = admin;
    Ok(Json(json!({
        "survivor": survivor.to_typed_string(),
        "absorbed": absorbed.to_typed_string(),
        "merged_at": ts(time::OffsetDateTime::now_utc()),
    }))
    .into_response())
}
