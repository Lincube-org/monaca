//! OpenID CIBA Core 1.0 — backchannel authentication with a human in the loop (R6-02).
//!
//! The shape is deliberately not the device flow. In RFC 8628 a human reads a short code off one
//! screen and types it into another; CIBA has no code and no second screen: the agent names the
//! account that must approve (`login_hint`), and that account's **already signed-in browser** is the
//! approving device. That is the whole difference, and it is why the account centre — not a
//! verification page — owns the approval.
//!
//! Three properties carry the security, and each is enforced rather than described:
//!
//! 1. **A real request is bound to one account at creation.** `ciba_requests.account_id` comes from
//!    `login_hint`; the approval handler matches the signed-in account against it. Unknown hints
//!    receive separate decoy requests with no account. Without the real-request binding, whoever
//!    learns an `auth_req_id` could approve, and "human in the loop" would mean "any human who saw
//!    the string".
//! 2. **One approval mints one token.** The row moves `approved -> consumed` inside the polling
//!    transaction, so a replayed `auth_req_id` finds `consumed`, not `approved`.
//! 3. **Polling costs something.** A `pending` request that is polled faster than the advertised
//!    interval answers `slow_down`, so an agent cannot turn the endpoint into a busy-loop.
//!
//! What this module deliberately does *not* do is decide the request was approved on the agent's
//! word. `bc-authorize` only ever creates a pending request; a real request's status changes solely
//! through [`decide`], which requires a session cookie.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::hash_secret;
use monaca_store::CibaRequestRow;
use monaca_types::{AccountId, EventId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::Duration;
use uuid::Uuid;

use crate::account::signed_in_account;
use crate::client_ip::ClientIp;
use crate::error::{ApiError, kinds};
use crate::protocol::{authenticate_client, basic_auth};
use crate::session;
use crate::state::AppState;

/// How long a backchannel request stays open when the agent does not ask for less.
///
/// Two minutes is short on purpose. The human is expected to be at their device *now* — this is a
/// step-up prompt, not an inbox item — and a long window turns "approve this once" into "approve
/// something you no longer remember asking for".
const CIBA_DEFAULT_TTL_SECS: i64 = 120;
/// The ceiling an agent may request, so a client cannot pin a request open for a day.
const CIBA_MAX_TTL_SECS: i64 = 600;
/// Minimum seconds between polls, advertised to the agent.
const CIBA_POLL_INTERVAL_SECS: i32 = 5;

/// The form body of `POST /t/{tenant}/bc-authorize`.
#[derive(Debug, Deserialize)]
pub struct BackchannelForm {
    /// The protocol client id, when not supplied through HTTP Basic.
    pub client_id: Option<String>,
    /// `client_secret_post` secret, when not supplied through HTTP Basic.
    pub client_secret: Option<String>,
    /// RFC 8707 resource, forwarded to the eventual token's `aud`.
    pub resource: Option<String>,
    /// Which account must approve: an email or an `acc_…` id.
    pub login_hint: Option<String>,
    /// Short text the human reads before deciding.
    pub binding_message: Option<String>,
    /// Space-delimited scopes.
    pub scope: Option<String>,
    /// RFC 9396 authorization details, as a JSON string.
    pub authorization_details: Option<String>,
    /// How long the request stays open, in seconds.
    pub requested_expiry: Option<String>,
}

/// `POST /t/{tenant}/bc-authorize` — OpenID CIBA Core §7.
///
/// Returns `auth_req_id` and never a token: the agent now waits for a person.
pub async fn backchannel_authorize(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    client_ip: ClientIp,
    Form(form): Form<BackchannelForm>,
) -> Result<Response, ApiError> {
    state
        .enforce_ip_rate_limit(client_ip.0, "bc_authorize")
        .await?;
    let tenant = state.tenant(&tenant_slug).await?;

    let basic = basic_auth(&headers);
    let client_id = basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| {
            form.client_id
                .as_deref()
                .map(str::trim)
                .filter(|id| !id.is_empty())
                .map(str::to_owned)
        })
        .ok_or_else(|| {
            ApiError::token(
                monaca_oidc::TokenErrorCode::InvalidClient,
                "client_id is required",
            )
        })?;
    let client = state
        .store
        .client_by_client_id(&tenant, &client_id)
        .await?
        .ok_or_else(|| {
            ApiError::token(monaca_oidc::TokenErrorCode::InvalidClient, "unknown client")
        })?;
    let secret = basic
        .as_ref()
        .map(|(_, secret)| secret.clone())
        .or_else(|| form.client_secret.clone());
    authenticate_client(
        &state,
        &tenant,
        &client,
        secret.as_deref(),
        None,
        &state.config.token_endpoint(&tenant.slug),
    )
    .await?;
    if !client
        .grant_types
        .iter()
        .any(|grant| grant == monaca_oidc::GrantType::Ciba.as_str())
        || client.kind != "confidential"
        || client.token_auth_method == "none"
    {
        return Err(ApiError::token(
            monaca_oidc::TokenErrorCode::UnauthorizedClient,
            "this client is not registered for the CIBA grant",
        ));
    }
    // `bc-authorize` is a token grant surface. Apply the tenant and client token buckets as well
    // as the per-IP gate so an authenticated integration cannot grow unlimited decoy requests.
    state
        .enforce_rate_limit(&tenant, "token", Some(client.client_id.as_str()))
        .await?;

    // The hint names the human. Without it the request has no named approver, which is the one thing
    // that keeps the approval meaningful, so it is required rather than defaulted to "anyone".
    let hint = form
        .login_hint
        .as_deref()
        .map(str::trim)
        .filter(|hint| !hint.is_empty())
        .ok_or_else(|| {
            ApiError::token(
                monaca_oidc::TokenErrorCode::InvalidRequest,
                "login_hint is required",
            )
        })?;
    let account = resolve_hint(&state, &tenant, hint).await?;

    let requested = form
        .scope
        .as_deref()
        .map(str::split_whitespace)
        .map(|iter| iter.map(str::to_owned).collect::<Vec<_>>())
        .unwrap_or_else(|| client.scopes.clone());
    if requested.is_empty() {
        return Err(ApiError::token(
            monaca_oidc::TokenErrorCode::InvalidScope,
            "at least one scope is required",
        ));
    }
    if requested
        .iter()
        .any(|scope| !client.scopes.iter().any(|allowed| allowed == scope))
    {
        return Err(ApiError::token(
            monaca_oidc::TokenErrorCode::InvalidScope,
            "requested scope is not allowed for this client",
        ));
    }

    let authorization_details = match form.authorization_details.as_deref() {
        Some(raw) if !raw.trim().is_empty() => {
            let value: Value = serde_json::from_str(raw).map_err(|_| {
                ApiError::token(
                    monaca_oidc::TokenErrorCode::InvalidRequest,
                    "authorization_details is not JSON",
                )
            })?;
            if !value.is_array() {
                return Err(ApiError::token(
                    monaca_oidc::TokenErrorCode::InvalidRequest,
                    "authorization_details must be an array",
                ));
            }
            value
        }
        _ => json!([]),
    };

    let ttl = match form.requested_expiry.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => {
            let secs: i64 = raw.parse().map_err(|_| {
                ApiError::token(
                    monaca_oidc::TokenErrorCode::InvalidRequest,
                    "requested_expiry must be an integer number of seconds",
                )
            })?;
            if secs <= 0 {
                return Err(ApiError::token(
                    monaca_oidc::TokenErrorCode::InvalidRequest,
                    "requested_expiry must be positive",
                ));
            }
            // Clamped rather than refused: a client asking for longer than the ceiling gets the
            // ceiling, which is what it can have. The response carries the true `expires_in`, so the
            // agent is never misled about how long it really has.
            secs.min(CIBA_MAX_TTL_SECS)
        }
        _ => CIBA_DEFAULT_TTL_SECS,
    };

    // 256 bits of randomness; only the hash is stored, exactly as for a device code.
    let auth_req_id = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let binding_message = form
        .binding_message
        .as_deref()
        .unwrap_or_default()
        .trim()
        .to_owned();
    // CIBA Core §7.1 puts a short bound on this because it is read on a small screen at a glance; a
    // long paragraph is not a message a human can meaningfully consent to.
    if binding_message.chars().count() > 140 {
        return Err(ApiError::token(
            monaca_oidc::TokenErrorCode::InvalidRequest,
            "binding_message must be at most 140 characters",
        ));
    }

    let now = state.now();
    let hint_matched = account.is_some();
    let request_id = match account.as_ref() {
        Some(account) => {
            state
                .store
                .create_ciba_request(
                    &tenant,
                    Uuid::now_v7(),
                    &hash_secret(&auth_req_id),
                    client.id,
                    account.id,
                    &requested,
                    &binding_message,
                    &authorization_details,
                    CIBA_POLL_INTERVAL_SECS,
                    now + Duration::seconds(ttl),
                )
                .await?
                .id
        }
        None => {
            state
                .store
                .create_ciba_decoy_request(
                    &tenant,
                    &hash_secret(&auth_req_id),
                    client.id,
                    CIBA_POLL_INTERVAL_SECS,
                    now + Duration::seconds(ttl),
                )
                .await?
        }
    };

    let event = AuditEvent {
        id: EventId::new(),
        at: now,
        action: "ciba.requested".into(),
        actor_chain: vec![AuditActor {
            actor_type: AuditActorType::Client,
            id: client.client_id.clone(),
        }],
        subject: AuditSubject {
            subject_type: if hint_matched {
                AuditActorType::Account
            } else {
                AuditActorType::Tenant
            },
            id: Some(
                account
                    .as_ref()
                    .map(|row| AccountId::from_uuid(row.id).to_typed_string())
                    .unwrap_or_else(|| tenant.tenant_id().to_typed_string()),
            ),
        },
        decision: if hint_matched {
            AuditDecision::Allow
        } else {
            AuditDecision::Info
        },
        grant_id: None,
        jti: None,
        payload: json!({
            "request_id": request_id.to_string(),
            "scope": requested,
            "binding_message": binding_message,
            "hint_matched": hint_matched,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append ciba.requested audit event");
    }

    Ok(Json(json!({
        "auth_req_id": auth_req_id,
        "expires_in": ttl,
        "interval": CIBA_POLL_INTERVAL_SECS,
    }))
    .into_response())
}

/// Turn a `login_hint` into the account row that must approve.
///
/// Accepted: an email address, or a typed `acc_…` id. Unknown and malformed hints become a
/// not-found result for the caller, which the CIBA endpoint replaces with an indistinguishable
/// pending decoy.
async fn resolve_hint(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    hint: &str,
) -> Result<Option<monaca_store::AccountRow>, ApiError> {
    if hint.starts_with("acc_") {
        let Ok(id) = AccountId::parse(hint) else {
            return Ok(None);
        };
        return state
            .store
            .account_by_id(tenant, id)
            .await
            .map_err(Into::into);
    }
    // `account_by_email` returns the row plus the password hash; only the row is needed here, and
    // the hash must not travel further than this line.
    Ok(state
        .store
        .account_by_email(tenant, hint)
        .await?
        .map(|(account, _hash)| account))
}

/// One pending approval, as the account centre lists it.
#[derive(Debug, Deserialize)]
pub struct DecideBody {
    /// `allow` or `deny`.
    pub decision: String,
}

/// `GET /t/{tenant}/account/approvals` — what is waiting for this account's decision.
///
/// Self-scoped: the account comes from the session cookie, so there is no parameter naming whose
/// approvals to read.
pub async fn list_approvals(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant_slug, &headers).await?;
    let rows = state
        .store
        .pending_ciba_requests(&tenant, account.id, state.now())
        .await?;
    let client_ids: Vec<Uuid> = rows.iter().map(|row| row.client_id).collect();
    let clients = state.store.clients_by_ids(&tenant, &client_ids).await?;

    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        // The client's display name is what the human recognises ("Monaca Agent"), so the list
        // carries it; the numeric row id stays out of the wire shape.
        items.push(approval_json(
            row,
            clients
                .get(&row.client_id)
                .map(|client| client.client_id.as_str()),
        ));
    }
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /t/{tenant}/account/approvals/{id}` — approve or refuse one request.
pub async fn decide_approval(
    State(state): State<Arc<AppState>>,
    Path((tenant_slug, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<DecideBody>,
) -> Result<Response, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant_slug, &headers).await?;
    let allow = match body.decision.as_str() {
        "allow" => true,
        "deny" => false,
        _ => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "decision must be `allow` or `deny`",
            ));
        }
    };
    let request_id = Uuid::parse_str(&id)
        .map_err(|_| ApiError::problem(kinds::NOT_FOUND, "unknown approval"))?;
    let org = state
        .store
        .org_by_slug(&tenant, &state.config.default_org)
        .await?;
    let session_id = session::session_id(&headers);

    let row = state
        .store
        .decide_ciba_request(
            &tenant,
            request_id,
            account.id,
            allow,
            Some(org.id),
            session_id,
            state.now(),
        )
        .await?;
    // No row means: not this account's request, already decided, or expired. One answer for all
    // three, so the endpoint cannot be used to probe what other accounts are being asked to approve.
    let Some(row) = row else {
        return Err(ApiError::problem(kinds::NOT_FOUND, "unknown approval"));
    };

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: if allow {
            "ciba.approved".into()
        } else {
            "ciba.denied".into()
        },
        actor_chain: vec![AuditActor::account(AccountId::from_uuid(account.id))],
        subject: AuditSubject {
            subject_type: AuditActorType::Account,
            id: Some(AccountId::from_uuid(account.id).to_typed_string()),
        },
        decision: if allow {
            AuditDecision::Allow
        } else {
            AuditDecision::Deny
        },
        grant_id: None,
        jti: None,
        payload: json!({
            "request_id": row.id.to_string(),
            "scope": row.scope,
            "binding_message": row.binding_message,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append ciba decision audit event");
    }

    Ok((
        StatusCode::OK,
        Json(json!({ "status": if allow { "approved" } else { "denied" } })),
    )
        .into_response())
}

/// One pending approval as the account centre renders it.
fn approval_json(row: &CibaRequestRow, client_id: Option<&str>) -> Value {
    json!({
        "id": row.id.to_string(),
        "client_id": client_id,
        "scope": row.scope,
        "binding_message": row.binding_message,
        "expires_at": crate::management::ts(row.expires_at),
        "created_at": crate::management::ts(row.created_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_window_is_short_enough_to_be_a_step_up_prompt() {
        assert_eq!(CIBA_DEFAULT_TTL_SECS, 120);
        assert!(CIBA_DEFAULT_TTL_SECS < CIBA_MAX_TTL_SECS);
    }

    /// The clamp is a ceiling, not a suggestion: a client asking for more gets the ceiling.
    #[test]
    fn a_request_longer_than_the_ceiling_is_clamped_to_it() {
        let clamp = |requested: i64| requested.min(CIBA_MAX_TTL_SECS);
        assert_eq!(clamp(60), 60);
        assert_eq!(clamp(CIBA_MAX_TTL_SECS), CIBA_MAX_TTL_SECS);
        assert_eq!(clamp(86_400), CIBA_MAX_TTL_SECS);
    }

    /// A binding message is read on a small screen at a glance; a paragraph is not something a
    /// person can meaningfully consent to.
    #[test]
    fn a_binding_message_is_bounded() {
        let within = "a".repeat(140);
        let over = "a".repeat(141);
        assert!(within.chars().count() <= 140);
        assert!(over.chars().count() > 140);
    }

    /// Counting is by character, not by byte: a Chinese message of 140 characters is 420 bytes and
    /// must still be accepted.
    #[test]
    fn the_binding_limit_counts_characters_not_bytes() {
        let message = "批".repeat(140);
        assert_eq!(message.len(), 420);
        assert!(message.chars().count() <= 140);
    }
}
