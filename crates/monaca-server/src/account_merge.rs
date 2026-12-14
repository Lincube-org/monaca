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
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::MergeRefusal;
use monaca_types::{AccountId, EventId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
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
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Accounts,
    )
    .await?;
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

    // The only place that can answer "who merged whom" after the absorbed account is gone. It is
    // written even though the merge already committed: an audit failure must not undo an identity
    // change, but it must be visible in the log.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "account.merged".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: Some(survivor.to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "survivor": survivor.to_typed_string(),
            "absorbed": absorbed.to_typed_string(),
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append account.merged audit event");
    }
    Ok(Json(json!({
        "survivor": survivor.to_typed_string(),
        "absorbed": absorbed.to_typed_string(),
        "merged_at": ts(time::OffsetDateTime::now_utc()),
    }))
    .into_response())
}
