//! API keys for automation — R5-04.
//!
//! An API key is a bearer credential a script presents directly to `/v1`. It is deliberately not a
//! client secret: a client secret authenticates a *client* at the token endpoint and never reaches
//! a resource, while a key is checked on every management request.
//!
//! Three properties are load-bearing:
//!
//! 1. **The plaintext is shown once.** Only the SHA-256 of the secret half is stored, so a lost key
//!    is rotated rather than recovered.
//! 2. **A key is a ceiling, not a grant.** When the key belongs to an account, its `access` and
//!    `scopes` are compared against that account's *live* roles on every request and the weaker
//!    wins, so revoking a role narrows every key the account holds without touching the keys.
//! 3. **Revocation is immediate.** The lookup is a primary-key read on every request, so there is
//!    no token cache to outlive a revoke.
//!
//! The credential shape is `mon_<key_id>_<secret>`, and the resource id is `akey_<key_id>`: the
//! two are distinct so a listing can name a key without ever printing something usable.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::{ApiKeyRow, TenantRow};
use monaca_types::{AccountId, EventId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::error::{ApiError, kinds};
use crate::management::{
    AdminPrincipal, ManagementAccess, ManagementFamily, authorize_admin_family,
};
use crate::state::AppState;

/// The prefix the credential carries, so a leaked string is recognisable as one.
pub const CREDENTIAL_PREFIX: &str = "mon_";

/// The prefix the resource id carries, so an id can never be mistaken for a credential.
pub const ID_PREFIX: &str = "akey_";

/// Characters in the public id half. 16 symbols over a 36-character alphabet is ~82 bits, far more
/// than needed to avoid a collision, and short enough that the credential stays one line.
const KEY_ID_LEN: usize = 16;

/// Bytes of randomness in the secret half: 256 bits, the ceiling for a bearer credential that must
/// stay unguessable for its whole life.
const SECRET_BYTES: usize = 32;

/// The alphabet the public id is drawn from: lowercase digits and letters, so it survives a URL, a
/// shell argument and a copy-paste without escaping.
const ID_ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// `POST /v1/api-keys`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateApiKeyBody {
    /// A human label. Required: an unlabelled machine credential is unmanageable.
    pub name: String,
    /// The scope ceiling. At least one entry, and each must be a valid scope.
    pub scopes: Vec<String>,
    /// `read`, `write` or `full`; defaults to `read`, the least privilege that is still useful.
    #[serde(default)]
    pub access: Option<String>,
    /// An optional lifetime in days. Absent means "until revoked".
    #[serde(default)]
    pub expires_in_days: Option<i64>,
    /// An absolute expiry as an RFC 3339 timestamp.
    ///
    /// Takes precedence over `expires_in_days`, and may be in the past: a key that is already
    /// expired is a legitimate way to hand out a credential that must be replaced before use.
    #[serde(default)]
    pub expires_at: Option<String>,
    /// The organisation this key acts in, for SCIM Groups (ADR-0007 option 1).
    ///
    /// Optional because every non-SCIM key works across the whole tenant. A key that carries it can
    /// be used on `/scim/v2/Groups`; a key without it is refused there with `400`, rather than
    /// silently acting on "the first organisation".
    #[serde(default)]
    pub org: Option<String>,
}

/// A generated credential: the plaintext exists only in the response that created it.
struct GeneratedSecret {
    secret: String,
}

impl GeneratedSecret {
    fn draw() -> Self {
        use rand_core::RngCore;
        let mut bytes = [0u8; SECRET_BYTES];
        rand_core::OsRng.fill_bytes(&mut bytes);
        Self {
            secret: hex::encode(bytes),
        }
    }
}

/// Draw a new public id.
fn generate_key_id() -> String {
    use rand_core::RngCore;
    let mut rng = rand_core::OsRng;
    (0..KEY_ID_LEN)
        .map(|_| ID_ALPHABET[(rng.next_u32() % ID_ALPHABET.len() as u32) as usize] as char)
        .collect()
}

/// The credential a caller presents: `mon_<key_id>_<secret>`.
fn credential(key_id: &str, secret: &str) -> String {
    format!("{CREDENTIAL_PREFIX}{key_id}_{secret}")
}

/// The resource id a caller addresses: `akey_<key_id>`.
fn resource_id(key_id: &str) -> String {
    format!("{ID_PREFIX}{key_id}")
}

/// Split a presented credential into its id and secret halves.
///
/// Returns `None` for anything that is not exactly the documented shape, so a JWT or a stray
/// string is never mistaken for a key and never reaches a database read.
pub fn parse_credential(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix(CREDENTIAL_PREFIX)?;
    let (key_id, secret) = rest.split_once('_')?;
    if !valid_key_id(key_id) || secret.len() != SECRET_BYTES * 2 {
        return None;
    }
    if !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((key_id, secret))
}

/// Split a path id into the key's public half, refusing anything that is not `akey_<16>`.
pub fn parse_resource_id(raw: &str) -> Option<&str> {
    let key_id = raw.strip_prefix(ID_PREFIX)?;
    valid_key_id(key_id).then_some(key_id)
}

fn valid_key_id(key_id: &str) -> bool {
    key_id.len() == KEY_ID_LEN && key_id.bytes().all(|byte| ID_ALPHABET.contains(&byte))
}

/// The tier a stored `access` value names.
///
/// An unknown value is refused rather than defaulted: a corrupted row must not silently become
/// full access.
fn access_of(raw: &str) -> Option<ManagementAccess> {
    match raw {
        "read" => Some(ManagementAccess::Read),
        "write" => Some(ManagementAccess::Write),
        "full" => Some(ManagementAccess::Full),
        _ => None,
    }
}

/// The canonical spelling of a requested tier.
fn access_name(access: ManagementAccess) -> &'static str {
    match access {
        ManagementAccess::Full => "full",
        ManagementAccess::Write => "write",
        _ => "read",
    }
}

/// Resolve an API key into the same principal a JWT produces.
///
/// This is the whole authentication path: one primary-key read, one constant-time comparison, and
/// then the same tier check the JWT path uses — so a key can never take a path a token could not.
pub async fn principal_from_key(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    required: ManagementAccess,
    allow_archived: bool,
) -> Result<(TenantRow, AdminPrincipal), ApiError> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or_else(|| ApiError::problem(kinds::UNAUTHORIZED, "a bearer token is required"))?;

    let (key_id, secret) = parse_credential(raw.trim())
        .ok_or_else(|| ApiError::problem(kinds::UNAUTHORIZED, "the token is malformed"))?;

    let tenant = tenant_for_key(state, headers, key_id).await?;

    let Some(found) = state.store.api_key_by_id(&tenant, key_id).await? else {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "the token is malformed",
        ));
    };
    let row = found.key();

    // Constant-time: a mismatch must not reveal how much of the secret was right.
    if !constant_time_eq(
        monaca_crypto::hash_secret(secret).as_bytes(),
        found.secret_hash.as_bytes(),
    ) {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "the token is malformed",
        ));
    }

    let now = state.now();
    if !row.is_usable(now) {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "this API key is revoked or expired",
        ));
    }

    let key_access = access_of(&row.access)
        .ok_or_else(|| ApiError::internal("the API key row carries an unknown access tier"))?;

    if !tenant.is_active() && !(allow_archived && tenant.state == "archived") {
        return Err(ApiError::problem(
            kinds::TENANT_SUSPENDED,
            "this tenant is suspended; contact its administrator",
        ));
    }

    // An account-owned key is bounded by that account's live roles; a tenant-owned key (created by
    // an automation client, which has no account) stands on its own tier. In both cases the key's
    // own `access` is a ceiling.
    let (effective, owner_uuid, account_id) = match state
        .store
        .account_by_id(
            &tenant,
            AccountId::from_uuid(row.account_id.unwrap_or_else(uuid::Uuid::nil)),
        )
        .await?
    {
        Some(owner) if row.account_id.is_some() => {
            if owner.state != "active" {
                return Err(ApiError::problem(
                    kinds::UNAUTHORIZED,
                    "the API key's owner is not active",
                ));
            }
            let owner_access = state
                .store
                .account_liveness(&tenant, owner.account_id(), None, None)
                .await?
                .map(|live| live.management_level)
                .map(ManagementAccess::from_level)
                .unwrap_or(ManagementAccess::None);

            // The key's scope list is a ceiling on what the owner's roles already grant, so a key
            // can never widen access — only refuse some of it.
            let owner_scopes = state
                .store
                .account_roles(&tenant, owner.account_id())
                .await?
                .into_iter()
                .flat_map(|role| role.permissions)
                .collect::<std::collections::HashSet<_>>();
            if let Some(outside) = row
                .scopes
                .iter()
                .find(|scope| !owner_scopes.contains(*scope) && !is_universal_scope(scope))
            {
                return Err(ApiError::problem(
                    kinds::INSUFFICIENT_SCOPE,
                    format!("this API key's `{outside}` scope is no longer granted to its owner"),
                ));
            }

            let weaker = if (key_access as i32) < (owner_access as i32) {
                key_access
            } else {
                owner_access
            };
            (weaker, owner.id, Some(owner.account_id()))
        }
        // A tenant-owned key has no account, so its actor is the tenant itself. The credential
        // that minted it already held full management, which is why this cannot exceed it.
        _ => (key_access, tenant.tenant_id().uuid(), None),
    };

    if (effective as i32) < (required as i32) {
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            "this API key does not grant the required management access",
        ));
    }

    // Best-effort: a failed touch must not fail the request it is recording.
    let _ = state.store.touch_api_key(&tenant, row.id, now).await;

    Ok((
        tenant,
        AdminPrincipal {
            subject: resource_id(&row.key_id),
            account_id,
            actor_uuid: owner_uuid,
            access: effective,
            scope_ceiling: Some(row.scopes.clone()),
        },
    ))
}

/// Which tenant a key belongs to.
///
/// A credential carries no tenant, and `/v1` has no tenant in its path. The `X-Monaca-Tenant`
/// header makes a multi-tenant deployment explicit. A deployment with exactly one active tenant
/// may omit it. When multiple tenants are active, the request is refused before any per-tenant key
/// lookup, so unauthenticated traffic cannot turn key authentication into a tenant scan.
async fn tenant_for_key(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    key_id: &str,
) -> Result<TenantRow, ApiError> {
    if let Some(slug) = headers
        .get("x-monaca-tenant")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return state.tenant(slug).await;
    }
    if state.config.production {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "X-Monaca-Tenant is required for API-key authentication in production",
        ));
    }
    let candidates = state
        .store
        .tenants()
        .await?
        .into_iter()
        .filter(|tenant| tenant.is_active())
        .collect::<Vec<_>>();
    let [tenant] = candidates.as_slice() else {
        return Err(if candidates.is_empty() {
            ApiError::problem(kinds::UNAUTHORIZED, "the token is malformed")
        } else {
            ApiError::problem(
                kinds::INVALID_REQUEST,
                "X-Monaca-Tenant is required when multiple tenants are active",
            )
        });
    };
    if state
        .store
        .api_key_by_id(tenant, key_id)
        .await?
        .is_some()
    {
        return Ok(tenant.clone());
    }
    // No tenant holds the id. The answer must not distinguish "wrong tenant" from "wrong secret",
    // so it is the same 401 the comparison would produce.
    Err(ApiError::problem(
        kinds::UNAUTHORIZED,
        "the token is malformed",
    ))
}

/// Scopes every account holds by virtue of being signed in, so a key naming one is never stale.
fn is_universal_scope(scope: &str) -> bool {
    matches!(
        scope,
        "openid"
            | "profile"
            | "email"
            | "phone"
            | "offline_access"
            | "monaca:admin"
            // ADR 0010: a family scope is narrower than the admin tier it derives from, so a key
            // may name one without the owner having to grant it explicitly as a role permission.
            | "monaca:admin:clients"
            | "monaca:admin:orgs"
            | "monaca:admin:scim"
            | "monaca:admin:hooks"
            | "monaca:admin:domains"
            | "monaca:admin:agents"
            | "monaca:admin:audit"
            | "monaca:admin:api-keys"
            | "monaca:admin:accounts"
            | "monaca:admin:connectors"
            | "monaca:admin:resources"
            | "monaca:admin:templates"
            | "monaca:admin:policies"
            | "monaca:admin:sign-in"
            | "monaca:admin:usage"
            | "monaca:admin:workload-trust"
            | "monaca:admin:mcp"
            // ADR-0007's SCIM scope. It is the provisioning credential's own narrow scope, not a
            // role permission, so an account-owned key may name it without being stale.
            | "scim:users"
    )
}

/// Compare two byte strings without an early exit.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// `GET /v1/api-keys`.
#[utoipa::path(
    get,
    path = "/v1/api-keys",
    tag = "management",
    summary = "List API keys",
    responses(
        (status = 200, description = "Every key the tenant holds, newest first and including revoked ones.", body = crate::schemas::ApiKeyList)
    )
)]
pub async fn list_api_keys(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::ApiKeys,
    )
    .await?;
    let rows = state.store.api_keys(&tenant).await?;
    Ok(Json(json!({
        "items": rows.iter().map(key_json).collect::<Vec<_>>(),
    })))
}

/// `GET /v1/api-keys/{key}`.
#[utoipa::path(
    get,
    path = "/v1/api-keys/{key}",
    tag = "management",
    summary = "Read one API key",
    params(("key" = String, Path, description = "The akey_ id")),
    responses(
        (status = 200, description = "The key metadata; the secret is never included.", body = crate::schemas::ApiKeyView),
        (status = 404, description = "No such key.")
    )
)]
pub async fn get_api_key(
    State(state): State<Arc<AppState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::ApiKeys,
    )
    .await?;
    let key_id = parse_resource_id(&raw_id)
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no such API key"))?;
    let row = state
        .store
        .api_key(&tenant, key_id)
        .await?
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no such API key"))?;
    Ok(Json(key_json(&row)))
}

/// `POST /v1/api-keys`.
///
/// The plaintext appears in this response and nowhere else, ever.
#[utoipa::path(
    post,
    path = "/v1/api-keys",
    tag = "management",
    summary = "Create an API key",
    request_body = CreateApiKeyBody,
    responses(
        (status = 201, description = "The key and its one-time mon_ credential.", body = crate::schemas::CreatedApiKeyView),
        (status = 400, description = "A blank or over-long name, an empty or duplicated scope list, an invalid scope, an unknown access tier, or an out-of-range expiry.")
    )
)]
pub async fn create_api_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateApiKeyBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let (tenant, principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Full,
        ManagementFamily::ApiKeys,
    )
    .await?;

    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "name must be 1–100 characters",
        ));
    }
    if body.scopes.is_empty() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "an API key must carry at least one scope",
        ));
    }
    let mut seen = std::collections::HashSet::new();
    for scope in &body.scopes {
        if !monaca_oidc::valid_scope(scope) {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("`{scope}` is not a valid scope"),
            ));
        }
        if !seen.insert(scope.as_str()) {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("`{scope}` is listed twice"),
            ));
        }
    }

    let access = access_of(body.access.as_deref().unwrap_or("read")).ok_or_else(|| {
        ApiError::problem(kinds::INVALID_REQUEST, "access must be read, write or full")
    })?;

    let now = state.now();
    let expires_at = match body.expires_at.as_deref() {
        Some(raw) => Some(
            OffsetDateTime::parse(raw.trim(), &time::format_description::well_known::Rfc3339)
                .map_err(|_| {
                    ApiError::problem(
                        kinds::INVALID_REQUEST,
                        "expires_at must be an RFC 3339 timestamp",
                    )
                })?,
        ),
        None => match body.expires_in_days {
            None => None,
            Some(days) if (1..=3650).contains(&days) => Some(now + time::Duration::days(days)),
            Some(_) => {
                return Err(ApiError::problem(
                    kinds::INVALID_REQUEST,
                    "expires_in_days must be between 1 and 3650",
                ));
            }
        },
    };

    let org_id = match body.org.as_deref().map(str::trim) {
        None | Some("") => None,
        Some(raw) => Some(
            monaca_types::OrgId::parse(raw)
                .map_err(|_| {
                    ApiError::problem(kinds::INVALID_REQUEST, "org must be an `org_…` id")
                })?
                .uuid(),
        ),
    };

    let key_id = generate_key_id();
    let secret = GeneratedSecret::draw();
    let event = AuditEvent {
        id: EventId::new(),
        at: now,
        action: "api_key.created".into(),
        actor_chain: vec![principal.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "key_id": key_id,
            "name": name,
            "scopes": &body.scopes,
            "access": access_name(access),
            "expires_at": expires_at.map(|value| value.unix_timestamp()),
        }),
    };
    let row = state
        .store
        .insert_api_key_audited(
            &tenant,
            &key_id,
            &monaca_crypto::hash_secret(&secret.secret),
            name,
            principal.account_id,
            &body.scopes,
            access_name(access),
            expires_at,
            principal.actor_uuid,
            org_id,
            &event,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "id": resource_id(&row.key_id),
            "key_id": row.key_id,
            "name": row.name,
            "account_id": row.account_id.map(|id| AccountId::from_uuid(id).to_typed_string()),
            "scopes": row.scopes,
            "access": row.access,
            "expires_at": row.expires_at.map(|value| value.unix_timestamp()),
            "last_used_at": Value::Null,
            "revoked_at": Value::Null,
            "created_at": row.created_at.unix_timestamp(),
            "active": true,
            // Shown exactly once: it is not recoverable, only rotatable.
            "key": credential(&row.key_id, &secret.secret),
        })),
    ))
}

/// `POST /v1/api-keys/{key}/rotate`.
///
/// Rotation issues a new secret for the same row, so the id, the name, the scopes and the audit
/// history all survive while the old credential stops working on the next request.
#[utoipa::path(
    post,
    path = "/v1/api-keys/{key}/rotate",
    tag = "management",
    summary = "Rotate an API key secret",
    params(("key" = String, Path, description = "The akey_ id")),
    responses(
        (status = 200, description = "The same key with a new one-time credential.", body = crate::schemas::RotatedApiKeyView),
        (status = 404, description = "No such key, or it was revoked.")
    )
)]
pub async fn rotate_api_key(
    State(state): State<Arc<AppState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Full,
        ManagementFamily::ApiKeys,
    )
    .await?;
    let key_id = parse_resource_id(&raw_id)
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no such API key"))?;

    let secret = GeneratedSecret::draw();
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "api_key.rotated".into(),
        actor_chain: vec![principal.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "key_id": key_id }),
    };
    let Some(row) = state
        .store
        .rotate_api_key_audited(
            &tenant,
            key_id,
            &monaca_crypto::hash_secret(&secret.secret),
            &event,
        )
        .await?
    else {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no such API key, or it was revoked",
        ));
    };

    Ok(Json(json!({
        "id": resource_id(&row.key_id),
        "key_id": row.key_id,
        "name": row.name,
        "scopes": row.scopes,
        "access": row.access,
        "created_at": row.created_at.unix_timestamp(),
        "key": credential(&row.key_id, &secret.secret),
    })))
}

/// `DELETE /v1/api-keys/{key}`.
/// `POST /v1/api-keys/{key}/purge` — forget a key that is already revoked.
///
/// Revoking keeps the row on purpose: the list is the record of which credentials existed. That makes
/// the list grow, and a dead credential nobody will ever audit again is clutter. This removes the row
/// only when it is already refused on every request, and it is audited.
#[utoipa::path(
    post,
    path = "/v1/api-keys/{key}/purge",
    tag = "management",
    summary = "Delete an already-revoked API key",
    params(("key" = String, Path, description = "The akey_ id")),
    responses(
        (status = 204, description = "The row is gone."),
        (status = 404, description = "No such key, or it is still active.")
    )
)]
pub async fn purge_api_key(
    State(state): State<Arc<AppState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (tenant, principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Full,
        ManagementFamily::ApiKeys,
    )
    .await?;
    let key_id = parse_resource_id(&raw_id)
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no such API key"))?;
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "api_key.purged".into(),
        actor_chain: vec![principal.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "key_id": key_id }),
    };
    if !state
        .store
        .purge_api_key_audited(&tenant, key_id, &event)
        .await?
    {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no such API key, or it is still active",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/v1/api-keys/{key}",
    tag = "management",
    summary = "Revoke an API key",
    params(("key" = String, Path, description = "The akey_ id")),
    responses(
        (status = 204, description = "Revoked; the credential is refused on the next request."),
        (status = 404, description = "No such key, or it was already revoked.")
    )
)]
pub async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    Path(raw_id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (tenant, principal) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Full,
        ManagementFamily::ApiKeys,
    )
    .await?;
    let key_id = parse_resource_id(&raw_id)
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no such API key"))?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "api_key.revoked".into(),
        actor_chain: vec![principal.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Deny,
        grant_id: None,
        jti: None,
        payload: json!({ "key_id": key_id }),
    };
    if !state
        .store
        .revoke_api_key_audited(&tenant, key_id, &event)
        .await?
    {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no such API key, or it was already revoked",
        ));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// The public shape of a key: everything except the secret, which is not in the row.
fn key_json(row: &ApiKeyRow) -> Value {
    let now = OffsetDateTime::now_utc();
    json!({
        "id": resource_id(&row.key_id),
        "key_id": row.key_id,
        "name": row.name,
        "account_id": row.account_id.map(|id| AccountId::from_uuid(id).to_typed_string()),
        "scopes": row.scopes,
        "access": row.access,
        "expires_at": row.expires_at.map(|value| value.unix_timestamp()),
        "last_used_at": row.last_used_at.map(|value| value.unix_timestamp()),
        "revoked_at": row.revoked_at.map(|value| value.unix_timestamp()),
        "created_at": row.created_at.unix_timestamp(),
        // A listing that made the caller compare timestamps would be a worse interface than a
        // computed answer.
        "active": row.is_usable(now),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_generated_credential_parses_back() {
        let key_id = generate_key_id();
        let secret = GeneratedSecret::draw();
        let plaintext = credential(&key_id, &secret.secret);
        let (parsed_id, parsed_secret) = parse_credential(&plaintext).expect("round trip");
        assert_eq!(parsed_id, key_id);
        assert_eq!(parsed_secret, secret.secret);
        assert!(plaintext.starts_with("mon_"));
    }

    #[test]
    fn the_key_id_is_the_documented_shape() {
        let key_id = generate_key_id();
        assert_eq!(key_id.len(), KEY_ID_LEN);
        assert!(key_id.bytes().all(|byte| ID_ALPHABET.contains(&byte)));
        assert_eq!(GeneratedSecret::draw().secret.len(), SECRET_BYTES * 2);
    }

    #[test]
    fn two_keys_never_collide() {
        assert_ne!(generate_key_id(), generate_key_id());
        assert_ne!(
            GeneratedSecret::draw().secret,
            GeneratedSecret::draw().secret
        );
    }

    #[test]
    fn anything_that_is_not_a_key_is_refused() {
        // A JWT must never be mistaken for a key and reach a database read.
        assert!(parse_credential("eyJhbGciOiJFUzI1NiJ9.e30.sig").is_none());
        assert!(parse_credential("").is_none());
        assert!(parse_credential("mon_").is_none());
        assert!(parse_credential("mon_short_abc").is_none());
        let bad = format!(
            "mon_{}_{}",
            "a".repeat(KEY_ID_LEN),
            "z".repeat(SECRET_BYTES * 2)
        );
        assert!(parse_credential(&bad).is_none());
        let bad_id = format!(
            "mon_{}_{}",
            "A".repeat(KEY_ID_LEN),
            "a".repeat(SECRET_BYTES * 2)
        );
        assert!(parse_credential(&bad_id).is_none());
    }

    #[test]
    fn the_resource_id_round_trips_and_is_not_a_credential() {
        let key_id = generate_key_id();
        let id = resource_id(&key_id);
        assert!(id.starts_with("akey_"));
        assert_eq!(parse_resource_id(&id), Some(key_id.as_str()));
        // An id is never accepted as a credential, and a credential is never accepted as an id.
        assert!(parse_credential(&id).is_none());
        assert!(parse_resource_id(&credential(&key_id, &GeneratedSecret::draw().secret)).is_none());
        assert!(parse_resource_id("akey_").is_none());
        assert!(parse_resource_id("nope").is_none());
    }

    #[test]
    fn an_unknown_access_tier_is_refused_rather_than_defaulted() {
        assert!(access_of("read").is_some());
        assert!(access_of("write").is_some());
        assert!(access_of("full").is_some());
        // A corrupted row must not silently become full access.
        assert!(access_of("admin").is_none());
        assert!(access_of("").is_none());
    }

    #[test]
    fn the_comparison_rejects_a_differing_byte_anywhere() {
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abcdef", b"abcde"));
        assert!(!constant_time_eq(b"", b"a"));
    }
}
