//! Tenant webhooks — docs/contracts/m0.md §6.2, §8.1.
//!
//! A webhook is an outbound subscription to audit actions. When the server appends a matching
//! event it posts the event to the tenant's endpoint, signed with a tenant-specific key. Delivery
//! happens after the audit row is committed, in a detached task: a slow or dead endpoint must
//! never delay the request that produced the event. This is the explicit server fallback until a
//! webhook worker is deployed, not a second hidden worker implementation.
//!
//! The signing key is sealed at rest (like every credential blob). It is returned once when the
//! webhook is created and again when it is rotated; a list never echoes it, so a stolen console
//! session cannot read every tenant's keys.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use hmac::{Hmac, Mac};
use monaca_audit::{AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::{generate_challenge, seal};
use monaca_oidc::is_absolute_http_url;
use monaca_store::{Store, WebhookDeliveryRow, WebhookRow};
use monaca_types::{EventId, TenantId, TypedId, WebhookDeliveryId, WebhookId};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::Sha256;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
use crate::state::AppState;

/// Audit actions a tenant may subscribe to.
///
/// These are the actions appended through [`AppState::audit_tenant`] and
/// [`AppState::audit_org`]. Actions written straight into an org schema inside a business
/// transaction (member, agent and grant changes) are not in this catalog yet: subscribing to them
/// would promise a delivery the server cannot make.
pub const WEBHOOK_EVENTS: &[&str] = &[
    "account.created",
    "account.updated",
    "account.deleted",
    "account.suspended",
    "account.reactivated",
    "account.security_changed",
    "account.password_reset",
    "client.created",
    "client.updated",
    "client.secret_rotated",
    "client.deleted",
    "client.access_rules_updated",
    "connector.created",
    "connector.updated",
    "connector.deleted",
    "social_sign_in.succeeded",
    "social_sign_in.failed",
    "social_identity.linked",
    "social_identity.unlinked",
    "sso_connector.created",
    "sso_connector.deleted",
    "interaction.sign_in.succeeded",
    "interaction.sign_in.failed",
    "org.created",
    "org.archived",
    "org.reactivated",
    "org.domain.added",
    "org.domain.removed",
    "org.invitation.created",
    "org.invitation.revoked",
    "resource.created",
    "resource.updated",
    "resource.deleted",
    "role.created",
    "role.deleted",
    "session.logout",
    "session.revoked",
    "session.revoked_all",
    "sign_in_experience.updated",
    "signing_key.rotated",
    "signing_key.retired",
    "webhook.created",
    "webhook.updated",
    "webhook.deleted",
    "webhook.secret_rotated",
    "mcp_server.created",
    "mcp_server.updated",
    "mcp_server.deleted",
    "tool.invoked",
    "tool.completed",
    "tool.denied",
];

/// Attempts per delivery. A transient outage should not lose the event; a dead endpoint should not
/// keep a task alive forever.
const MAX_ATTEMPTS: u32 = 3;

/// Pause before the second and third attempt.
const RETRY_DELAYS_MS: [u64; 2] = [500, 1_500];

/// Per-attempt budget of the pinned delivery client.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(10);

/// The header carrying `sha256=<hex HMAC of the raw body>`.
pub const SIGNATURE_HEADER: &str = "x-monaca-signature";

/// The header naming the audit action, so a receiver can route without parsing first.
pub const EVENT_HEADER: &str = "x-monaca-event";

/// The header carrying the receiver's deduplication key.
///
/// The name is `X-Monaca-Delivery-Id` because that is what the contract promised before replay
/// existed: a receiver written against it already deduplicates on this value, and the retry and
/// replay paths must not break it by renaming the header. It is also in the body as
/// `idempotency_key` for a receiver that prefers to read it there.
pub const IDEMPOTENCY_HEADER: &str = "x-monaca-delivery-id";

/// `POST /v1/webhooks` body.
#[derive(Debug, Deserialize)]
pub struct CreateWebhookBody {
    /// Absolute http(s) endpoint.
    pub url: String,
    /// Audit actions to deliver.
    pub events: Vec<String>,
}

/// `PATCH /v1/webhooks/{webhook}` body. Every member is optional; at least one is required.
#[derive(Debug, Deserialize)]
pub struct UpdateWebhookBody {
    /// New endpoint.
    pub url: Option<String>,
    /// Replacement subscription set.
    pub events: Option<Vec<String>>,
    /// Pause or resume deliveries.
    pub enabled: Option<bool>,
}

/// `GET /v1/webhooks/{webhook}/deliveries` query.
#[derive(Debug, Deserialize)]
pub struct DeliveriesQuery {
    /// Page size, default 50, max 200.
    pub limit: Option<i64>,
}

/// `GET /v1/webhooks` — every subscription the tenant configured.
pub async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Hooks,
    )
    .await?;
    let rows = state.store.webhooks(&tenant).await?;
    let items: Vec<Value> = rows.iter().map(webhook_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /v1/webhooks` — subscribe an endpoint.
pub async fn create_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateWebhookBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let url = check_endpoint(&body.url)?;
    let events = check_events(&body.events)?;

    let secret = new_secret();
    let sealed =
        seal(&state.tenant_dek(&tenant)?, secret.as_bytes()).map_err(ApiError::internal)?;
    // The row and its event are one transaction; the id is chosen here because the event names it.
    let webhook_id = WebhookId::new();
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "webhook.created".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "webhook_id": webhook_id.to_typed_string(),
            "url": url,
            "events": events,
        }),
    };
    let row = state
        .store
        .create_webhook_audited(&tenant, webhook_id, url, &events, &sealed, &event)
        .await?;
    state.audit_after_commit(&tenant, &event).await;

    // The secret is shown exactly here (and on rotation); it is never part of a list.
    let mut value = webhook_json(&row);
    value["secret"] = json!(secret);
    Ok((StatusCode::CREATED, Json(value)).into_response())
}

/// `PATCH /v1/webhooks/{webhook}` — change the endpoint, the subscriptions or the pause state.
pub async fn update_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpdateWebhookBody>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;
    if body.url.is_none() && body.events.is_none() && body.enabled.is_none() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "at least one field must be present",
        ));
    }
    let url = body.url.as_deref().map(check_endpoint).transpose()?;
    let events = body.events.as_deref().map(check_events).transpose()?;

    let row = state
        .store
        .update_webhook(&tenant, id, url, events.as_deref(), body.enabled)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook"))?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "webhook.updated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "webhook_id": id.to_typed_string(),
            "url": row.url,
            "events": row.events,
            "enabled": row.enabled,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append webhook.updated audit event");
    }

    Ok(Json(webhook_json(&row)))
}

/// `POST /v1/webhooks/{webhook}/secret` — replace the signing key and return the new one.
pub async fn rotate_webhook_secret(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;

    let secret = new_secret();
    let sealed =
        seal(&state.tenant_dek(&tenant)?, secret.as_bytes()).map_err(ApiError::internal)?;
    // The rotation and its event share a transaction: the operator has to be able to say when the
    // old secret stopped being valid.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "webhook.secret_rotated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "webhook_id": id.to_typed_string() }),
    };
    let row = state
        .store
        .rotate_webhook_secret_audited(&tenant, id, &sealed, &event)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook"))?;
    state.audit_after_commit(&tenant, &event).await;

    Ok(Json(
        json!({ "id": id.to_typed_string(), "secret": secret }),
    ))
}

/// `DELETE /v1/webhooks/{webhook}` — remove the subscription and its delivery history.
pub async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;
    // The row and its event leave together: a subscription that disappears without a record is
    // worse than one that stays, because nobody can tell removal from never-existed.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "webhook.deleted".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "webhook_id": id.to_typed_string() }),
    };
    if !state
        .store
        .delete_webhook_audited(&tenant, id, &event)
        .await?
    {
        return Err(ApiError::not_found("webhook"));
    }
    state.audit_after_commit(&tenant, &event).await;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /v1/webhooks/{webhook}/deliveries` — the recent outcomes of one subscription.
pub async fn list_webhook_deliveries(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<DeliveriesQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;
    if state.store.webhook(&tenant, id).await?.is_none() {
        return Err(ApiError::not_found("webhook"));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = state.store.webhook_deliveries(&tenant, id, limit).await?;
    let items: Vec<Value> = rows.iter().map(delivery_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `GET /v1/webhooks/{webhook}/dead-letters` — deliveries that ran out of attempts and were not
/// replayed yet.
///
/// This is the operator's work list: each row still holds its payload, so a replay needs no
/// re-derivation and no guess about what the endpoint should have received.
pub async fn list_webhook_dead_letters(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Query(query): Query<DeliveriesQuery>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;
    if state.store.webhook(&tenant, id).await?.is_none() {
        return Err(ApiError::not_found("webhook"));
    }
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let rows = state.store.webhook_dead_letters(&tenant, id, limit).await?;
    let items: Vec<Value> = rows.iter().map(delivery_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /v1/webhooks/{webhook}/deliveries/{delivery}/replay` — re-send one dead letter.
///
/// The stored payload is re-sent byte for byte, so the receiver gets exactly what it missed. The
/// idempotency key is the same one, which is what makes a replay safe: an endpoint that deduplicates
/// performs its side effect once even if it already saw the failed attempt.
pub async fn replay_webhook_delivery(
    State(state): State<Arc<AppState>>,
    Path((id, delivery)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_webhook_id(&id)?;
    // The path carries the typed id the listing prints (`dlv_…`), not a bare uuid: an operator
    // copies the value they were shown, and accepting only one spelling would make that copy fail.
    let delivery_id = WebhookDeliveryId::parse(delivery.trim())
        .map(|parsed| parsed.uuid())
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a delivery id"))?;

    let hook = state
        .store
        .webhook(&tenant, id)
        .await?
        .ok_or_else(|| ApiError::not_found("webhook"))?;
    let row = state
        .store
        .webhook_delivery(&tenant, id, delivery_id)
        .await?
        .ok_or_else(|| ApiError::not_found("delivery"))?;

    // Two things can be replayed: a dead letter (recover a missed event) and a successful delivery
    // (prove to a receiver that deduplication works, or re-deliver after the endpoint lost it). A
    // delivery still in flight is refused, because its own retries are already running.
    let Some(payload) = row.payload else {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "this delivery predates payload retention and cannot be replayed",
        ));
    };

    // Claim first: two concurrent replays of one delivery must not both send.
    if !state
        .store
        .claim_webhook_replay(&tenant, id, delivery_id, state.now())
        .await?
    {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this delivery was already replayed",
        ));
    }

    let secret = state
        .open_tenant_id(&tenant.tenant_id(), &hook.secret_enc)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or_else(|| ApiError::internal("the webhook signing key could not be opened"))?;
    let body = serde_json::to_vec(&payload).map_err(ApiError::internal)?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "webhook.replayed".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "webhook_id": WebhookId::from_uuid(id.uuid()).to_typed_string(),
            "delivery_id": delivery_id.to_string(),
            "event": row.event,
            "idempotency_key": row.idempotency_key,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append webhook.replayed audit event");
    }

    // The replay runs detached, like the original delivery: the endpoint may be slow or dead, and
    // the caller asked for a retry, not for a synchronous wait.
    //
    // The stored payload already names its delivery, so re-sending it byte for byte preserves the
    // idempotency key — which is exactly what makes a replay safe for a receiver that deduplicates.
    let store = Arc::clone(&state.store);
    let db_name = tenant.db_name.clone();
    let url = hook.url.clone();
    let event_name = row.event.clone();
    let allow_private = state.config.allow_private_outbound || !state.config.production;
    tokio::spawn(async move {
        deliver(
            store,
            db_name,
            url,
            secret,
            body,
            id.uuid(),
            event_name,
            delivery_id,
            Some(delivery_id),
            allow_private,
        )
        .await;
    });

    Ok(Json(json!({
        "replayed": true,
        "delivery_id": delivery_id.to_string(),
        "idempotency_key": row.idempotency_key,
    })))
}

fn parse_webhook_id(raw: &str) -> Result<WebhookId, ApiError> {
    WebhookId::parse(raw).map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a webhook id"))
}

fn check_endpoint(raw: &str) -> Result<&str, ApiError> {
    let url = raw.trim();
    if !is_absolute_http_url(url) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "url must be an absolute http(s) URL",
        ));
    }
    Ok(url)
}

/// Refuse an endpoint that resolves somewhere a tenant may not point this server.
///
/// The shape check above is not enough: a name that resolves to loopback, a private range or a
/// cloud metadata address turns a webhook into an internal probe, and the administrator typing it
/// deserves the refusal at that moment rather than a dead letter later.
async fn check_endpoint_reachable(url: &str, allow_private: bool) -> Result<(), ApiError> {
    match crate::outbound::guard(url, 443, allow_private).await {
        Ok(_) => Ok(()),
        Err(refusal) => Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!(
                "{} (private outbound allowed: {allow_private})",
                refusal.detail()
            ),
        )),
    }
}

/// Trim and de-duplicate a subscription set, and refuse anything outside the catalog.
fn check_events(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut events: Vec<String> = Vec::new();
    for event in raw {
        let event = event.trim();
        if !WEBHOOK_EVENTS.contains(&event) {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("`{event}` is not a subscribable event"),
            ));
        }
        if !events.iter().any(|existing| existing == event) {
            events.push(event.to_owned());
        }
    }
    if events.is_empty() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "events must name at least one audit action",
        ));
    }
    Ok(events)
}

/// `whsec_` plus 64 lowercase hex characters — 256 bits from the OS.
fn new_secret() -> String {
    format!("whsec_{}", hex::encode(generate_challenge()))
}

/// The HMAC-SHA256 over the exact request body, in the `sha256=<hex>` form.
pub fn signature(secret: &str, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// The JSON body posted to the endpoint. See §6.2 for the shape.
pub fn webhook_body(row: &WebhookRow, event: &AuditEvent) -> Value {
    webhook_body_for(row, event, Uuid::now_v7())
}

/// The delivery payload, naming the delivery so a receiver can deduplicate on it.
///
/// `idempotency_key` equals the delivery id, which is what the `X-Monaca-Delivery-Id` header
/// carries: a retry and a replay of one delivery send the same value, and a *different* event sends
/// a different one.
pub fn webhook_body_for(row: &WebhookRow, event: &AuditEvent, delivery_id: Uuid) -> Value {
    json!({
        "hook_id": WebhookId::from_uuid(row.id).to_typed_string(),
        "event": event.action,
        "created_at": ts(event.at),
        "idempotency_key": delivery_id.to_string(),
        "data": event,
    })
}

/// The key a receiver deduplicates on: the delivery, which is stable across retries and replays.
pub fn idempotency_key(delivery_id: Uuid) -> String {
    delivery_id.to_string()
}

/// Post a matching event to every enabled subscription, then return.
///
/// The task owns everything it needs, so the request that produced the event can finish first.
pub async fn dispatch(
    state: &Arc<AppState>,
    tenant_id: TenantId,
    db_name: &str,
    event: &AuditEvent,
) {
    let hooks = match state.store.webhooks_for_event(db_name, &event.action).await {
        Ok(hooks) => hooks,
        Err(err) => {
            tracing::warn!(%err, "could not read webhook subscriptions");
            return;
        }
    };
    if hooks.is_empty() {
        return;
    }
    for hook in hooks {
        let secret = match state
            .open_tenant_id(&tenant_id, &hook.secret_enc)
            .ok()
            .and_then(|bytes| String::from_utf8(bytes).ok())
        {
            Some(secret) => secret,
            None => {
                tracing::warn!(webhook = %WebhookId::from_uuid(hook.id), "webhook signing key could not be opened");
                continue;
            }
        };
        let delivery_id = Uuid::now_v7();
        // The body names the delivery too, so a receiver that only reads the body can still
        // deduplicate a retry or a replay against the first attempt.
        let body = match serde_json::to_vec(&webhook_body_for(&hook, event, delivery_id)) {
            Ok(body) => body,
            Err(err) => {
                tracing::warn!(%err, "webhook body could not be serialized");
                continue;
            }
        };

        let store = Arc::clone(&state.store);
        let db_name = db_name.to_owned();
        let url = hook.url.clone();
        let action = event.action.clone();
        let webhook_id = hook.id;
        let allow_private = state.config.allow_private_outbound || !state.config.production;
        tokio::spawn(async move {
            deliver(
                store,
                db_name,
                url,
                secret,
                body,
                webhook_id,
                action,
                delivery_id,
                None,
                allow_private,
            )
            .await;
        });
    }
}

/// Post one payload, retrying twice, and record the final outcome.
///
/// A delivery that exhausts its attempts is recorded as a **dead letter**: the payload is kept, so
/// an operator can replay it without re-deriving the event. The idempotency key rides along on
/// every attempt and every replay, so a receiver can deduplicate.
#[allow(clippy::too_many_arguments)]
async fn deliver(
    store: Arc<Store>,
    db_name: String,
    url: String,
    secret: String,
    body: Vec<u8>,
    webhook_id: Uuid,
    event: String,
    delivery_id: Uuid,
    replay_of: Option<Uuid>,
    allow_private: bool,
) {
    // The delivery id is the receiver's deduplication key: it is stable across the internal retries
    // and every replay because it names this delivery, not this attempt.
    let idempotency_key = delivery_id.to_string();
    let signature = signature(&secret, &body);
    let mut status_code = None;
    let mut error = None;
    let mut success = false;
    let mut attempts = 0;

    // The screen runs again at delivery time: the URL was checked when it was registered, but a
    // name can resolve to a public address then and to a metadata service now (DNS rebinding), and
    // the shared client follows redirects the registration check never saw. The pinned client
    // refuses both.
    let screened = match crate::outbound::guard(&url, 443, allow_private).await {
        Ok(guarded) => match crate::outbound::client(&guarded, DELIVERY_TIMEOUT) {
            Ok(client) => Some(client),
            Err(err) => {
                error = Some(format!("the delivery client could not be built: {err}"));
                None
            }
        },
        Err(refusal) => {
            error = Some(format!(
                "the outbound endpoint was refused: {}",
                refusal.detail()
            ));
            None
        }
    };
    if let Some(http) = screened {
        for attempt in 0..MAX_ATTEMPTS {
            attempts += 1;
            let response = http
            .post(&url)
            .header("content-type", "application/json")
            .header("user-agent", "monaca-webhook/0.1")
            .header(EVENT_HEADER, &event)
            .header(SIGNATURE_HEADER, &signature)
            // The receiver deduplicates on this, so it must be identical on a retry and a replay.
            .header(IDEMPOTENCY_HEADER, &idempotency_key)
            .body(body.clone())
            .send()
            .await;
            match response {
                Ok(response) => {
                    let code = response.status().as_u16();
                    status_code = Some(i32::from(code));
                    if response.status().is_success() {
                        success = true;
                        error = None;
                        break;
                    }
                    error = Some(format!("the endpoint answered {code}"));
                }
                Err(err) => {
                    status_code = None;
                    error = Some(err.to_string());
                }
            }
            if attempt + 1 < MAX_ATTEMPTS {
                let delay = RETRY_DELAYS_MS[attempt as usize];
                tokio::time::sleep(Duration::from_millis(delay)).await;
            }
        }
    }

    if success {
        tracing::info!(%event, attempts, "webhook delivered");
    } else {
        tracing::warn!(%event, attempts, error = ?error, "webhook dead-lettered");
    }
    let payload = serde_json::from_slice::<Value>(&body).ok();
    if let Err(err) = store
        .record_webhook_delivery(
            &db_name,
            delivery_id,
            webhook_id,
            &event,
            status_code,
            success,
            i32::try_from(attempts).unwrap_or(i32::MAX),
            error.as_deref(),
            payload.as_ref(),
            &idempotency_key,
            // A failure that has run out of attempts is a dead letter; one that succeeded is not.
            !success,
            replay_of,
        )
        .await
    {
        tracing::warn!(%err, "could not record webhook delivery");
    }
}

fn webhook_json(row: &WebhookRow) -> Value {
    json!({
        "id": WebhookId::from_uuid(row.id).to_typed_string(),
        "url": row.url,
        "events": row.events,
        "enabled": row.enabled,
        "created_at": ts(row.created_at),
        "updated_at": ts(row.updated_at),
    })
}

fn delivery_json(row: &WebhookDeliveryRow) -> Value {
    // A three-state answer rather than two booleans: "succeeded", "dead-lettered" (exhausted and
    // awaiting a replay) and "failed" (gave up for another reason) are what an operator acts on.
    let status = if row.success {
        "delivered"
    } else if row.dead_lettered_at.is_some() {
        "dlq"
    } else {
        "failed"
    };
    json!({
        "id": WebhookDeliveryId::from_uuid(row.id).to_typed_string(),
        "event": row.event,
        "status": status,
        "status_code": row.status_code,
        "success": row.success,
        "attempts": row.attempts,
        "error": row.error,
        "created_at": ts(row.created_at),
        // The receiver's deduplication key, echoed so an operator can correlate what the endpoint
        // logged with what the server sent.
        "idempotency_key": row.idempotency_key,
        "dead_lettered_at": row.dead_lettered_at.map(ts),
        "replayed_at": row.replayed_at.map(ts),
        "replay_of": row.replay_of.map(|id| WebhookDeliveryId::from_uuid(id).to_typed_string()),
        // The payload is omitted from the listing: it can be large, and a replay does not need the
        // caller to hold it. The dead-letter view is a work list, not an archive.
        "has_payload": row.payload.is_some(),
    })
}
