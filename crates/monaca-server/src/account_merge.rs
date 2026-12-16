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

    // Lock and check the tenant accounts before touching any organization schema. Every org write
    // and the tenant-side merge then share one database transaction.
    let orgs = state.store.all_orgs(&tenant).await?;
    let mut tx = state.store.begin_tenant(&tenant).await?;
    if let Err(refusal) = state
        .store
        .check_merge_accounts(&mut tx, survivor.uuid(), absorbed.uuid())
        .await?
    {
        tx.rollback().await?;
        return Err(merge_refusal_error(refusal));
    }

    for org in &orgs {
        let ctx = org.ctx(&tenant);
        state
            .store
            .set_org_transaction_context(&mut tx, &ctx)
            .await?;
        monaca_store::Store::merge_account_in_org(&mut tx, survivor.uuid(), absorbed.uuid())
            .await?;
    }
    state
        .store
        .set_tenant_transaction_context(&mut tx)
        .await?;

    match state
        .store
        .merge_accounts_in_transaction(&mut tx, survivor.uuid(), absorbed.uuid())
        .await?
    {
        Ok(()) => {}
        Err(refusal) => {
            tx.rollback().await?;
            return Err(merge_refusal_error(refusal));
        }
    }

    // This is the only surviving record of the absorbed account's identity, so it commits with the
    // cross-organization account changes.
    let merged_at = state.now();
    let event = AuditEvent {
        id: EventId::new(),
        at: merged_at,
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
    state
        .store
        .audit_append(&mut tx, "tenant", &event)
        .await?;
    tx.commit().await?;

    Ok(Json(json!({
        "survivor": survivor.to_typed_string(),
        "absorbed": absorbed.to_typed_string(),
        "merged_at": ts(merged_at),
    }))
    .into_response())
}

fn merge_refusal_error(refusal: MergeRefusal) -> ApiError {
    match refusal {
        MergeRefusal::WouldEscalate => ApiError::problem(
            kinds::INVALID_REQUEST,
            "the absorbed account is a tenant administrator and the survivor is not; a merge \
             must not hand over administrator rights as a side effect",
        ),
        MergeRefusal::IdentifierCollision(which) => ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("the absorbed account has an identifier the survivor already has: {which}"),
        ),
        MergeRefusal::UnknownAccount => ApiError::problem(kinds::INVALID_REQUEST, "unknown account"),
    }
}
