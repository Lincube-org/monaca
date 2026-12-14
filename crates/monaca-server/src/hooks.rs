//! Synchronous hooks — R8-03, docs/contracts/m0.md §6.2.
//!
//! A hook is called *during* a flow and the flow waits for its answer. That is the whole difference
//! from a webhook: a webhook observes, a hook decides. Five points exist:
//!
//! | point | runs | a deny means |
//! |---|---|---|
//! | `pre-sign-in` | before the password is accepted | the sign-in is refused, no session cookie |
//! | `post-sign-in` | after a successful first factor | the flow stops (the session already exists) |
//! | `pre-sign-up` | before an account is created | no account is created |
//! | `post-sign-up` | after an account is created | the flow stops |
//! | `pre-token` | before a token is minted | no token is issued |
//!
//! Three properties are load-bearing and are enforced here rather than documented:
//!
//! 1. **Bounded.** Every call has a deadline from the hook's own `timeout_ms`. A hook in the request
//!    path that can hang is an outage, not an extension point.
//! 2. **Explicit failure.** A timeout, a connection error or a non-2xx answer is decided by
//!    `fail_policy`: `fail_closed` refuses the flow, `fail_open` allows it. There is no third
//!    behaviour, and the choice is visible in the hook's row.
//! 3. **Never silently ignored.** A hook that is enabled and misconfigured fails the flow under
//!    `fail_closed` rather than being skipped, because "the policy check did not run" and "the
//!    policy check said yes" must not look the same.

use std::sync::Arc;
use std::time::Duration;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::{generate_challenge, seal};
use monaca_oidc::is_absolute_http_url;
use monaca_store::HookRow;
use monaca_types::{EventId, HookId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family, ts};
use crate::state::AppState;

/// The points a hook may occupy.
pub const HOOK_POINTS: &[&str] = &[
    "pre-sign-in",
    "post-sign-in",
    "pre-sign-up",
    "post-sign-up",
    "pre-token",
];

/// The points whose answer can refuse the flow.
///
/// A `post-*` hook runs after the thing it observes already happened, so its deny cannot undo it —
/// it stops the rest of the flow instead. This list exists so the code says which is which rather
/// than leaving it to a comment.
pub const BLOCKING_POINTS: &[&str] = &["pre-sign-in", "pre-sign-up", "pre-token"];

/// The header carrying the shared secret, when the hook has one.
///
/// The secret also travels as `Authorization: Bearer <secret>`, because that is the shape an
/// ordinary HTTP endpoint already knows how to check; this header is the explicit alternative for a
/// receiver that would rather not overload `Authorization`.
pub const SECRET_HEADER: &str = "x-monaca-hook-secret";

/// The header carrying `sha256=<hex HMAC of the raw body>`, the same scheme webhooks use.
pub const SIGNATURE_HEADER: &str = "x-monaca-signature";

/// The header naming the point, so a receiver can route without parsing.
pub const POINT_HEADER: &str = "x-monaca-hook-point";

/// `POST /v1/hooks` body.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateHookBody {
    /// One of `pre-sign-in`, `post-sign-in`, `pre-sign-up`, `post-sign-up`, `pre-token`.
    pub hook_point: String,
    /// Absolute http(s) endpoint.
    pub url: String,
    /// Whether the hook runs. Defaults to `true`.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// The wait budget in milliseconds, 50–10000. Defaults to 2000.
    #[serde(default)]
    pub timeout_ms: Option<i32>,
    /// `fail_closed` (default) or `fail_open`.
    #[serde(default)]
    pub fail_policy: Option<String>,
}

/// `PATCH /v1/hooks/{hook}` body. At least one member is required.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateHookBody {
    /// A new endpoint.
    pub url: Option<String>,
    /// Pause or resume.
    pub enabled: Option<bool>,
    /// A new wait budget.
    pub timeout_ms: Option<i32>,
    /// A new failure policy.
    pub fail_policy: Option<String>,
}

/// The decision a hook returned, after applying its failure policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HookDecision {
    /// The flow may continue.
    Allow,
    /// The flow must stop; the reason is the hook's own, or a synthesized one.
    Deny {
        /// The `error_code` the hook returned, when it named one.
        code: Option<String>,
        /// The human reason.
        message: String,
    },
}

/// What an allowing hook asked the server to add to the tokens it is about to mint.
///
/// Only `pre-token` uses this. The two maps are separate because an id token and an access token
/// are read by different parties: a claim meant for the application must not silently appear in the
/// token the resource server validates, and vice versa.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Enrichment {
    /// Claims to add to the id token.
    pub id_token_claims: serde_json::Map<String, Value>,
    /// Claims to add to the access token.
    pub access_token_claims: serde_json::Map<String, Value>,
}

/// The outcome of a hook that allowed the flow.
#[derive(Debug, Clone, Default)]
pub struct Allowed {
    /// Claims the hook asked to add, when it asked for any.
    pub enrichment: Enrichment,
}

/// What a hook is told about the flow it is deciding.
///
/// The payload is deliberately small and named: a hook receives the facts a policy needs, not the
/// whole request. A credential never appears here.
#[derive(Debug, Clone)]
pub struct HookContext {
    /// The point being called.
    pub point: &'static str,
    /// The tenant slug.
    pub tenant: String,
    /// The account's email, when one is known at this point.
    pub email: Option<String>,
    /// The account id, when one exists already.
    pub account_id: Option<String>,
    /// The client asking for the flow.
    pub client_id: Option<String>,
    /// The scopes being requested, at the points that know them.
    pub scopes: Vec<String>,
}

/// Run every enabled hook at `point`, in creation order, stopping at the first deny.
///
/// Returns the merged enrichment when the flow may continue, and an `ApiError` when it may not — so
/// a caller cannot forget to honour a deny, because the type makes the happy path the only one that
/// returns. Enrichment from several hooks merges left to right, so a later hook can override an
/// earlier one's claim.
pub async fn run(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    context: HookContext,
) -> Result<Allowed, ApiError> {
    let hooks = state.store.enabled_hooks(tenant, context.point).await?;
    if hooks.is_empty() {
        return Ok(Allowed::default());
    }

    let mut allowed = Allowed::default();
    // Sequential, not concurrent: a later hook may depend on an earlier one having passed, and the
    // first deny must stop the rest rather than racing them.
    for hook in hooks {
        let secret = hook
            .secret_enc
            .as_ref()
            .and_then(|sealed| state.open_tenant_id(&tenant.tenant_id(), sealed).ok())
            .and_then(|bytes| String::from_utf8(bytes).ok());

        let body = json!({
            "hook_point": context.point,
            "tenant": context.tenant,
            "email": context.email,
            "account_id": context.account_id,
            "client_id": context.client_id,
            "scopes": context.scopes,
        });
        let payload = serde_json::to_vec(&body).map_err(ApiError::internal)?;

        let allow_private = state.config.allow_private_outbound || !state.config.production;
        let (decision, enrichment) = call(allow_private, &hook, secret.as_deref(), &payload).await;

        // The outcome is audited either way: a hook that refused a sign-in is exactly the event an
        // operator needs to see, and a hook that timed out is the one they need to notice.
        let event = AuditEvent {
            id: EventId::new(),
            at: state.now(),
            action: match &decision {
                HookDecision::Allow => "hook.allowed".to_owned(),
                HookDecision::Deny { .. } => "hook.denied".to_owned(),
            },
            actor_chain: vec![monaca_audit::AuditActor {
                actor_type: monaca_audit::AuditActorType::Tenant,
                id: tenant.tenant_id().to_typed_string(),
            }],
            subject: AuditSubject {
                subject_type: monaca_audit::AuditActorType::Hook,
                id: Some(HookId::from_uuid(hook.id).to_typed_string()),
            },
            decision: match &decision {
                HookDecision::Allow => AuditDecision::Allow,
                HookDecision::Deny { .. } => AuditDecision::Deny,
            },
            grant_id: None,
            jti: None,
            payload: json!({
                "hook_point": context.point,
                "email": context.email,
                "client_id": context.client_id,
            }),
        };
        if let Err(err) = state.audit_tenant(tenant, &event).await {
            tracing::warn!(%err, "could not append hook audit event");
        }

        match decision {
            HookDecision::Allow => {
                allowed
                    .enrichment
                    .id_token_claims
                    .extend(enrichment.id_token_claims);
                allowed
                    .enrichment
                    .access_token_claims
                    .extend(enrichment.access_token_claims);
            }
            HookDecision::Deny { code, message } => {
                return Err(ApiError::problem(
                    kinds::HOOK_DENIED,
                    match code {
                        // The hook's own code is preserved in the detail so a caller can branch on
                        // it without the server inventing a taxonomy for somebody else's policy.
                        Some(code) => format!("{message} ({code})"),
                        None => message,
                    },
                ));
            }
        }
    }
    Ok(allowed)
}

/// Post the payload and turn the answer into a decision.
///
/// Every failure mode — timeout, transport error, non-2xx, an unparseable body — resolves through
/// the hook's `fail_policy`. The one thing that never happens is treating a failure as an allow
/// under `fail_closed`.
async fn call(
    allow_private: bool,
    hook: &HookRow,
    secret: Option<&str>,
    payload: &[u8],
) -> (HookDecision, Enrichment) {
    let budget = Duration::from_millis(u64::try_from(hook.timeout_ms).unwrap_or(2000));
    let fail_closed = hook.fail_policy != "fail_open";
    let failure = |reason: String| {
        if fail_closed {
            (
                HookDecision::Deny {
                    code: None,
                    message: format!(
                        "the {} hook could not be reached: {reason}",
                        hook.hook_point
                    ),
                },
                Enrichment::default(),
            )
        } else {
            (HookDecision::Allow, Enrichment::default())
        }
    };

    // Registration checked the URL once; this check is the one that binds the request to the
    // addresses it just resolved. A hook runs inside sign-in, so an unchecked URL here is the most
    // direct route from the login path to an internal service.
    let guarded = match crate::outbound::guard(&hook.url, 443, allow_private).await {
        Ok(guarded) => guarded,
        Err(refusal) => {
            return failure(format!(
                "the outbound endpoint was refused: {}",
                refusal.detail()
            ));
        }
    };
    let http = match crate::outbound::client(&guarded, budget) {
        Ok(client) => client,
        Err(err) => return failure(format!("the delivery client could not be built: {err}")),
    };
    let mut request = http
        .post(guarded.url.clone())
        .timeout(budget)
        .header("content-type", "application/json")
        .header("user-agent", "monaca-hook/0.1")
        .header(POINT_HEADER, &hook.hook_point)
        .body(payload.to_vec());
    if let Some(secret) = secret {
        // Both carriers are sent. `Authorization: Bearer` is what an ordinary endpoint already
        // knows how to check; the HMAC header proves the body was not altered in transit, which a
        // bearer token alone cannot.
        tracing::debug!(
            hook = %HookId::from_uuid(hook.id),
            point = %hook.hook_point,
            // Only the length is logged: a secret that reaches a log has to be rotated.
            secret_len = secret.len(),
            "calling a sync hook"
        );

        request = request
            .header(
                axum::http::header::AUTHORIZATION,
                format!("Bearer {secret}"),
            )
            .header(SECRET_HEADER, secret)
            .header(SIGNATURE_HEADER, signature(secret, payload));
    }

    // The budget is enforced around the whole exchange, not just the socket: `RequestBuilder::timeout`
    // bounds how long the client waits for the response, but a body that trickles can still exceed
    // it, and a hook in the request path must be bounded end to end. `tokio::time::timeout` is what
    // makes the deadline a property of the call rather than of one phase of it.
    let exchange = async {
        let response = request.send().await?;
        let status = response.status();
        let body: Value = response.json().await?;
        Ok::<_, reqwest::Error>((status, body))
    };

    let (status, body) = match tokio::time::timeout(budget, exchange).await {
        Ok(Ok(value)) => value,
        Ok(Err(err)) => return failure(format!("the request failed: {err}")),
        Err(_) => {
            return failure(format!("timed out after {} ms", hook.timeout_ms));
        }
    };

    if !status.is_success() {
        return failure(format!("the endpoint answered {}", status.as_u16()));
    }

    // Both spellings are accepted because a receiver written against either is correct: `decision`
    // names the outcome, `allow` is the boolean form. `allow: false` wins if they disagree, which
    // is the safe reading of an ambiguous answer.
    let allowed = match (
        body.get("allow").and_then(Value::as_bool),
        body.get("decision").and_then(Value::as_str),
    ) {
        (Some(false), _) => false,
        (_, Some("deny")) => false,
        (Some(true), _) => true,
        (_, Some("allow")) => true,
        // An answer that names neither is not an allow: a hook that forgot to decide must not be
        // read as permission.
        _ => return failure("the answer named neither `allow` nor `decision`".to_owned()),
    };

    if allowed {
        (HookDecision::Allow, enrichment_from(&body))
    } else {
        (
            HookDecision::Deny {
                code: body
                    .get("error_code")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                message: body
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("the sync hook refused this request")
                    .to_owned(),
            },
            Enrichment::default(),
        )
    }
}

/// Read the claim maps an allowing hook asked for.
///
/// A hook that returns none gets an empty enrichment, which is the same thing as not asking. A
/// member that is not an object is ignored rather than failing the flow: enrichment is decoration,
/// and a malformed one must not break a sign-in that the hook explicitly allowed.
fn enrichment_from(body: &Value) -> Enrichment {
    fn claims(value: Option<&Value>) -> serde_json::Map<String, Value> {
        value
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default()
    }
    let id_token_claims = claims(body.get("id_token_claims"));
    let access_token_claims = claims(body.get("access_token_claims"));
    if id_token_claims.is_empty() && access_token_claims.is_empty() {
        // A hook may name one shared `claims` map instead of the two separate ones.
        let shared = claims(body.get("claims"));
        return Enrichment {
            id_token_claims: shared.clone(),
            access_token_claims: shared,
        };
    }
    Enrichment {
        id_token_claims,
        access_token_claims,
    }
}

/// `sha256=<hex HMAC-SHA256 of the body>`, the same scheme webhooks use.
fn signature(secret: &str, body: &[u8]) -> String {
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key");
    mac.update(body);
    let hex = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    format!("sha256={hex}")
}

/// `GET /v1/hooks` — every hook the tenant configured.
#[utoipa::path(
    get,
    path = "/v1/hooks",
    tag = "management",
    summary = "List synchronous hooks",
    responses(
        (status = 200, description = "Every hook, grouped by point.")
    )
)]
pub async fn list_hooks(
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
    let rows = state.store.hooks(&tenant).await?;
    let items: Vec<Value> = rows.iter().map(hook_json).collect();
    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /v1/hooks` — configure a hook at one point.
#[utoipa::path(
    post,
    path = "/v1/hooks",
    tag = "management",
    summary = "Create a synchronous hook",
    request_body = CreateHookBody,
    responses(
        (status = 201, description = "The hook, plus its one-time secret when one was minted."),
        (status = 400, description = "An unknown point, a non-http url, an out-of-range budget or an unknown policy."),
        (status = 409, description = "A hook is already enabled at this point.")
    )
)]
pub async fn create_hook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateHookBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let point = check_point(&body.hook_point)?;
    let url = check_endpoint(&body.url)?;
    let timeout_ms = check_timeout(body.timeout_ms)?;
    let fail_policy = check_policy(body.fail_policy.as_deref())?;
    let enabled = body.enabled.unwrap_or(true);

    // A secret is always minted: a hook that cannot authenticate its caller is a hook anybody can
    // forge, and an operator who does not need it can ignore the returned value. It is hex rather
    // than raw bytes because it travels in a header, and a header value must be printable ASCII.
    let secret = hex(&generate_challenge());
    let sealed =
        seal(&state.tenant_dek(&tenant)?, secret.as_bytes()).map_err(ApiError::internal)?;

    let row = state
        .store
        .create_hook(
            &tenant,
            point,
            url,
            Some(&sealed),
            enabled,
            timeout_ms,
            fail_policy,
        )
        .await?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "hook.created".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Hook,
            id: Some(HookId::from_uuid(row.id).to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "hook_point": row.hook_point,
            "url": row.url,
            "enabled": row.enabled,
            "timeout_ms": row.timeout_ms,
            "fail_policy": row.fail_policy,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append hook.created audit event");
    }

    // The secret is shown exactly here; a list never echoes it.
    let mut value = hook_json(&row);
    value["secret"] = json!(secret);
    Ok((StatusCode::CREATED, Json(value)).into_response())
}

/// `PATCH /v1/hooks/{hook}` — change the endpoint, the budget, the policy or the pause state.
#[utoipa::path(
    patch,
    path = "/v1/hooks/{hook}",
    tag = "management",
    summary = "Update a synchronous hook",
    params(("hook" = String, Path, description = "The hok_ id")),
    request_body = UpdateHookBody,
    responses(
        (status = 200, description = "The updated hook."),
        (status = 400, description = "No field present, or a malformed one."),
        (status = 404, description = "No such hook."),
        (status = 409, description = "Enabling it would put two hooks at one point.")
    )
)]
pub async fn update_hook(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(body): Json<UpdateHookBody>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Hooks,
    )
    .await?;
    let id = parse_hook_id(&id)?;
    if body.url.is_none()
        && body.enabled.is_none()
        && body.timeout_ms.is_none()
        && body.fail_policy.is_none()
    {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "at least one field must be present",
        ));
    }
    let url = body.url.as_deref().map(check_endpoint).transpose()?;
    let timeout_ms = body
        .timeout_ms
        .map(|value| check_timeout(Some(value)))
        .transpose()?;
    let fail_policy = body
        .fail_policy
        .as_deref()
        .map(|value| check_policy(Some(value)))
        .transpose()?;

    let row = state
        .store
        .update_hook(
            &tenant,
            id,
            url,
            body.enabled,
            timeout_ms,
            fail_policy,
            None,
        )
        .await?
        .ok_or_else(|| ApiError::not_found("hook"))?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "hook.updated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Hook,
            id: Some(HookId::from_uuid(row.id).to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "hook_point": row.hook_point,
            "enabled": row.enabled,
            "timeout_ms": row.timeout_ms,
            "fail_policy": row.fail_policy,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append hook.updated audit event");
    }

    Ok(Json(hook_json(&row)))
}

/// `DELETE /v1/hooks/{hook}` — remove it.
#[utoipa::path(
    delete,
    path = "/v1/hooks/{hook}",
    tag = "management",
    summary = "Delete a synchronous hook",
    params(("hook" = String, Path, description = "The hok_ id")),
    responses(
        (status = 204, description = "Deleted."),
        (status = 404, description = "No such hook.")
    )
)]
pub async fn delete_hook(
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
    let id = parse_hook_id(&id)?;
    if !state.store.delete_hook(&tenant, id).await? {
        return Err(ApiError::not_found("hook"));
    }
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "hook.deleted".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: monaca_audit::AuditActorType::Hook,
            id: Some(HookId::from_uuid(id).to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "hook_id": HookId::from_uuid(id).to_typed_string() }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append hook.deleted audit event");
    }
    Ok(StatusCode::NO_CONTENT)
}

fn hook_json(row: &HookRow) -> Value {
    json!({
        "id": HookId::from_uuid(row.id).to_typed_string(),
        "hook_point": row.hook_point,
        "url": row.url,
        "enabled": row.enabled,
        "timeout_ms": row.timeout_ms,
        "fail_policy": row.fail_policy,
        "blocking": BLOCKING_POINTS.contains(&row.hook_point.as_str()),
        "created_at": ts(row.created_at),
        "updated_at": ts(row.updated_at),
    })
}

/// Accept either the typed id the API emits (`hok_…`) or a bare uuid.
///
/// The typed form is what the API returns and what an operator copies, so it is the normal path.
/// A bare uuid is accepted because a client that stored the id before the typed form existed, or
/// that strips prefixes when building a path, is still addressing the same row; refusing it would
/// be a gratuitous incompatibility rather than a safety property.
fn parse_hook_id(raw: &str) -> Result<Uuid, ApiError> {
    if let Ok(id) = HookId::parse(raw) {
        return Ok(id.uuid());
    }
    Uuid::parse_str(raw).map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a hook id"))
}

/// Lowercase hex, so a random secret is safe to put in a header.
fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn check_point(raw: &str) -> Result<&str, ApiError> {
    let point = raw.trim();
    if !HOOK_POINTS.contains(&point) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("hook_point must be one of {}", HOOK_POINTS.join(", ")),
        ));
    }
    Ok(point)
}

/// Refuse an endpoint that resolves somewhere a tenant may not point this server.
///
/// A sync hook runs inside sign-in, so a hook pointed at loopback or at a cloud metadata address
/// is the most direct way to turn the login path into an internal probe. Same rule as webhooks.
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

fn check_timeout(raw: Option<i32>) -> Result<i32, ApiError> {
    let value = raw.unwrap_or(2000);
    if !(50..=10_000).contains(&value) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "timeout_ms must be between 50 and 10000",
        ));
    }
    Ok(value)
}

fn check_policy(raw: Option<&str>) -> Result<&str, ApiError> {
    match raw.unwrap_or("fail_closed") {
        "fail_closed" => Ok("fail_closed"),
        "fail_open" => Ok("fail_open"),
        _ => Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "fail_policy must be fail_closed or fail_open",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_blocking_points_are_the_pre_ones() {
        // A post-* hook cannot undo what already happened, so only the pre-* points and pre-token
        // may refuse a flow. This asserts the split rather than leaving it to a comment.
        for point in HOOK_POINTS {
            let blocking = BLOCKING_POINTS.contains(point);
            assert_eq!(
                blocking,
                point.starts_with("pre-"),
                "`{point}` is classified wrongly"
            );
        }
    }

    #[test]
    fn an_unknown_point_is_refused() {
        assert!(check_point("pre-sign-in").is_ok());
        assert!(check_point("pre-token").is_ok());
        assert!(check_point("during-sign-in").is_err());
        assert!(check_point("").is_err());
    }

    #[test]
    fn the_budget_is_bounded_at_both_ends() {
        assert_eq!(check_timeout(None).unwrap(), 2000);
        assert_eq!(check_timeout(Some(50)).unwrap(), 50);
        assert_eq!(check_timeout(Some(10_000)).unwrap(), 10_000);
        // A budget below the floor would make every hook look dead; one above the ceiling is an
        // outage from the user's point of view.
        assert!(check_timeout(Some(49)).is_err());
        assert!(check_timeout(Some(10_001)).is_err());
    }

    #[test]
    fn the_policy_defaults_to_the_safe_one() {
        assert_eq!(check_policy(None).unwrap(), "fail_closed");
        assert_eq!(check_policy(Some("fail_open")).unwrap(), "fail_open");
        assert!(check_policy(Some("fail_whatever")).is_err());
    }

    #[test]
    fn a_non_http_endpoint_is_refused() {
        assert!(check_endpoint("http://example.test/hook").is_ok());
        assert!(check_endpoint("https://example.test/hook").is_ok());
        assert!(check_endpoint("ftp://example.test/hook").is_err());
        assert!(check_endpoint("/relative").is_err());
        assert!(check_endpoint("").is_err());
    }
}
