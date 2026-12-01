//! API keys for automation — R5-04.
//!
//! An API key is a bearer credential a script presents directly to `/v1`. It is deliberately not a
//! client secret: a client secret authenticates a *client* at the token endpoint and never reaches
//! a resource, while a key names an *account* and is checked on every management request.
//!
//! Three properties are load-bearing:
//!
//! 1. **The plaintext is shown once.** Only the SHA-256 of the secret half is stored, so a lost key
//!    is rotated rather than recovered.
//! 2. **A key is a ceiling, not a grant.** The key carries its own scope list and management tier,
//!    and the caller's *live* roles are still checked on every request. Revoking a role therefore
//!    narrows every key that account holds, without touching the keys.
//! 3. **Revocation is immediate.** The lookup is a primary-key read on every request, so there is
//!    no token cache to outlive a revoke.
//!
//! The credential shape is `mk_<key_id>_<secret>`: the `mk_` prefix lets a leak scanner recognise
//! it, the middle is the row's public id, and the tail is 256 bits of randomness.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::TenantRow;
use monaca_types::AccountId;
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::error::{ApiError, kinds};
use crate::management::{AdminPrincipal, ManagementAccess, authorize_management};
use crate::state::AppState;

/// The prefix every key carries, so a leaked string is recognisable as one.
pub const KEY_PREFIX: &str = "mk_";

/// Characters in the public id half. 16 base32-ish symbols is ~80 bits, far more than needed to
/// avoid a collision, and short enough that the whole credential stays one line in a config file.
const KEY_ID_LEN: usize = 16;

/// Bytes of randomness in the secret half. 32 bytes = 256 bits, which is the ceiling for a bearer
/// credential that must remain unguessable for its whole life.
const SECRET_BYTES: usize = 32;

/// The alphabet the public id is drawn from: lowercase digits and letters, so it survives a URL, a
/// shell argument and a copy-paste without escaping.
const ID_ALPHABET: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// `POST /v1/api-keys`.
#[derive(Debug, Deserialize)]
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
}

/// A generated credential: the plaintext exists only in this response.
struct GeneratedKey {
    key_id: String,
    secret: String,
}

/// `mk_<id>_<secret>`.
impl GeneratedKey {
    fn plaintext(&self) -> String {
        format!("{KEY_PREFIX}{}_{}", self.key_id, self.secret)
    }
}

/// Draw a key id and a secret.
fn generate_key() -> GeneratedKey {
    use rand_core::RngCore;

    let mut rng = rand_core::OsRng;
    let key_id: String = (0..KEY_ID_LEN)
        .map(|_| ID_ALPHABET[(rng.next_u32() % ID_ALPHABET.len() as u32) as usize] as char)
        .collect();
    let mut bytes = [0u8; SECRET_BYTES];
    rng.fill_bytes(&mut bytes);
    GeneratedKey {
        key_id,
        secret: hex::encode(bytes),
    }
}

/// Split a presented credential into its id and secret halves.
///
/// Returns `None` for anything that is not exactly the documented shape, so a JWT or a stray
/// string is never mistaken for a key and never reaches a database read.
pub fn parse_credential(raw: &str) -> Option<(&str, &str)> {
    let rest = raw.strip_prefix(KEY_PREFIX)?;
    let (key_id, secret) = rest.split_once('_')?;
    if key_id.len() != KEY_ID_LEN || secret.len() != SECRET_BYTES * 2 {
        return None;
    }
    if !key_id.bytes().all(|byte| ID_ALPHABET.contains(&byte)) {
        return None;
    }
    if !secret.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    Some((key_id, secret))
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
/// then the *same* `authorize_management` the JWT path uses — so the key can never exceed the
/// owner's live roles, and every handler keeps exactly one authorization implementation.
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

    // A key is tenant-scoped by its row, but the tenant is not in the credential. The path does not
    // carry it either on `/v1`, so the key must be resolved by trying the tenants the caller could
    // mean — which is exactly one, because `/v1` is the caller's own tenant. The tenant comes from
    // the `X-Monaca-Tenant` header, or from the single active tenant on a single-tenant host.
    let tenant = tenant_for_key(state, headers).await?;

    let Some(found) = state.store.api_key_by_id(&tenant, key_id).await? else {
        return Err(ApiError::problem(kinds::UNAUTHORIZED, "the token is malformed"));
    };
    let row = found.key();

    // Constant-time: a mismatch must not reveal how much of the secret was right.
    if !constant_time_eq(
        monaca_crypto::hash_secret(secret).as_bytes(),
        found.secret_hash.as_bytes(),
    ) {
        return Err(ApiError::problem(kinds::UNAUTHORIZED, "the token is malformed"));
    }

    let now = state.now();
    if !row.is_usable(now) {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "this API key is revoked or expired",
        ));
    }

    let key_access = access_of(&row.access).ok_or_else(|| {
        ApiError::internal("the API key row carries an unknown access tier")
    })?;

    // The key's own tier is a ceiling; the owner's live roles are the other. Taking the weaker of
    // the two is what makes "revoke the role, keep the key" safe.
    let account_id = AccountId::from_uuid(row.account_id);
    let (owner, owner_access) = live_owner(state, &tenant, account_id).await?;
    let effective = if (key_access as i32) < (owner_access as i32) {
        key_access
    } else {
        owner_access
    };
    if (effective as i32) < (required as i32) {
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            "this API key does not grant the required management access",
        ));
    }

    // The key's scope list narrows what the principal may ask for. It is a ceiling on the scopes
    // the account's roles already grant, so a key can never widen access — only refuse some of it.
    let owner_scopes = state
        .store
        .account_roles(&tenant, account_id)
        .await?
        .into_iter()
        .flat_map(|role| role.permissions)
        .collect::<std::collections::HashSet<_>>();
    if let Some(outside) = row
        .scopes
        .iter()
        .find(|scope| !owner_scopes.contains(*scope) && !is_universal_scope(scope))
    {
        // The key was minted when the role granted this scope; the role has since narrowed. The
        // key must not keep a permission the account no longer holds.
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            format!("this API key's `{outside}` scope is no longer granted to its owner"),
        ));
    }

    if !tenant.is_active() && !(allow_archived && tenant.state == "archived") {
        return Err(ApiError::problem(
            kinds::TENANT_SUSPENDED,
            "this tenant is suspended; contact its administrator",
        ));
    }

    // Best-effort: a failed touch must not fail the request it is recording.
    let _ = state.store.touch_api_key(&tenant, row.id, now).await;

    Ok((
        tenant,
        AdminPrincipal {
            subject: format!("key_{}", row.key_id),
            account_id: Some(account_id),
            actor_uuid: owner.id,
            access: effective,
            scope_ceiling: Some(row.scopes.clone()),
        },
    ))
}

/// Scopes every account holds by virtue of being signed in, so a key naming one is never stale.
fn is_universal_scope(scope: &str) -> bool {
    matches!(
        scope,
        "openid" | "profile" | "email" | "phone" | "offline_access" | "monaca:admin"
    )
}

/// The live access tier of the key's owner.
async fn live_owner(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    account_id: AccountId,
) -> Result<(monaca_store::AccountRow, ManagementAccess), ApiError> {
    let Some(account) = state.store.account_by_id(tenant, account_id).await? else {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "the API key's owner no longer exists",
        ));
    };
    if account.state != "active" {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "the API key's owner is not active",
        ));
    }
    // The same computation `authorize_management` performs for a JWT, reused so a key and a token
    // for the same account always agree.
    let level = state
        .store
        .account_liveness(tenant, account_id, None, None)
        .await?
        .map(|live| live.management_level)
        .unwrap_or(0);
    Ok((account, ManagementAccess::from_level(level)))
}

/// Which tenant a key belongs to.
///
/// `/v1` is single-tenant per host in the ordinary deployment, and the public origin names it. The
/// `X-Monaca-Tenant` header makes a multi-tenant deployment explicit rather than ambiguous, and is
/// refused when it names a tenant that is not active.
async fn tenant_for_key(
    state: &Arc<AppState>,
    headers: &HeaderMap,
) -> Result<TenantRow, ApiError> {
    let slug = headers
        .get("x-monaca-tenant")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| {
            ApiError::problem(
                kinds::UNAUTHORIZED,
                "an API key requires the X-Monaca-Tenant header",
            )
        })?;
    state.tenant(slug).await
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
pub async fn list_api_keys(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, ApiError> {
    let (tenant, _principal) =
        authorize_management(&state, &headers, ManagementAccess::Read, false).await?;
    let rows = state.store.api_keys(&tenant).await?;
    Ok(Json(json!({
        "items": rows.iter().map(key_json).collect::<Vec<_>>(),
    })))
}

/// `POST /v1/api-keys`.
///
/// The plaintext appears in this response and nowhere else, ever.
pub async fn create_api_key(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateApiKeyBody>,
) -> Result<(axum::http::StatusCode, Json<Value>), ApiError> {
    let (tenant, principal) =
        authorize_management(&state, &headers, ManagementAccess::Full, false).await?;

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

    let access = match body.access.as_deref().unwrap_or("read") {
        raw => access_of(raw).ok_or_else(|| {
            ApiError::problem(kinds::INVALID_REQUEST, "access must be read, write or full")
        })?,
    };

    let now = state.now();
    let expires_at = match body.expires_in_days {
        None => None,
        Some(days) if (1..=3650).contains(&days) => Some(now + time::Duration::days(days)),
        Some(_) => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "expires_in_days must be between 1 and 3650",
            ));
        }
    };

    let generated = generate_key();
    let secret_hash = monaca_crypto::hash_secret(&generated.secret);
    // The owner is the calling account: a key acts as the account that made it, so it can never
    // outlive or outrank the person who created it.
    let owner = principal.account_id.ok_or_else(|| {
        ApiError::problem(
            kinds::INVALID_REQUEST,
            "an API key must be created by an account, not by another key or a client",
        )
    })?;

    let row = state
        .store
        .insert_api_key(
            &tenant,
            &generated.key_id,
            &secret_hash,
            name,
            owner,
            &body.scopes,
            access_name(access),
            expires_at,
            principal.actor_uuid,
        )
        .await?;

    let event = AuditEvent {
        id: monaca_audit::EventId::new(),
        at: state.now(),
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
            "key_id": row.key_id,
            "name": row.name,
            "scopes": row.scopes,
            "access": row.access,
            "expires_at": row.expires_at.map(|value| value.unix_timestamp()),
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "api key created but the audit append failed");
    }

    Ok((
        axum::http::StatusCode::CREATED,
        Json(json!({
            "key": key_json(&row),
            // Shown exactly once: it is not recoverable, only rotatable.
            "credential": generated.plaintext(),
        })),
    ))
}

/// `DELETE /v1/api-keys/{key}`.
pub async fn revoke_api_key(
    State(state): State<Arc<AppState>>,
    Path(key_id): Path<String>,
    headers: HeaderMap,
) -> Result<axum::http::StatusCode, ApiError> {
    let (tenant, principal) =
        authorize_management(&state, &headers, ManagementAccess::Full, false).await?;
    if !state.store.revoke_api_key(&tenant, &key_id).await? {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "no such API key, or it was already revoked",
        ));
    }
    let event = AuditEvent {
        id: monaca_audit::EventId::new(),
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
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "api key revoked but the audit append failed");
    }
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The public shape of a key: everything except the secret, which is not in the row.
fn key_json(row: &monaca_store::ApiKeyRow) -> Value {
    let now = OffsetDateTime::now_utc();
    json!({
        "id": format!("key_{}", row.key_id),
        "key_id": row.key_id,
        "name": row.name,
        "account_id": AccountId::from_uuid(row.account_id).to_typed_string(),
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
        let generated = generate_key();
        let plaintext = generated.plaintext();
        let (key_id, secret) = parse_credential(&plaintext).expect("round trip");
        assert_eq!(key_id, generated.key_id);
        assert_eq!(secret, generated.secret);
        assert!(plaintext.starts_with("mk_"));
    }

    #[test]
    fn the_key_id_is_the_documented_shape() {
        let generated = generate_key();
        assert_eq!(generated.key_id.len(), KEY_ID_LEN);
        assert!(
            generated
                .key_id
                .bytes()
                .all(|byte| ID_ALPHABET.contains(&byte))
        );
        assert_eq!(generated.secret.len(), SECRET_BYTES * 2);
    }

    #[test]
    fn two_keys_never_collide() {
        let first = generate_key();
        let second = generate_key();
        assert_ne!(first.key_id, second.key_id);
        assert_ne!(first.secret, second.secret);
    }

    #[test]
    fn anything_that_is_not_a_key_is_refused() {
        // A JWT must never be mistaken for a key and reach a database read.
        assert!(parse_credential("eyJhbGciOiJFUzI1NiJ9.e30.sig").is_none());
        assert!(parse_credential("").is_none());
        assert!(parse_credential("mk_").is_none());
        assert!(parse_credential("mk_short_abc").is_none());
        // A valid shape but a non-hex secret.
        let bad = format!("mk_{}_{}", "a".repeat(KEY_ID_LEN), "z".repeat(SECRET_BYTES * 2));
        assert!(parse_credential(&bad).is_none());
        // A valid secret but an id with punctuation.
        let bad_id = format!("mk_{}_{}", "A".repeat(KEY_ID_LEN), "a".repeat(SECRET_BYTES * 2));
        assert!(parse_credential(&bad_id).is_none());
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
