//! `/internal/*` — §6.3.
//!
//! Shared-secret authenticated, never proxied by the gateway. This is the only interface through
//! which the Bun side writes core data.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::AuditEvent;
use monaca_store::topics;
use monaca_types::{OrgId, TenantId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::error::{ApiError, kinds};
use crate::state::AppState;

/// The internal write body — §6.3.
#[derive(Debug, Deserialize)]
pub struct AuditBody {
    /// Tenant slug.
    pub tenant: String,
    /// Org slug.
    pub org: String,
    /// The §8.1 event.
    pub event: AuditEvent,
}

/// Require the pinned internal client certificate when one is configured — R11-05.
///
/// The TLS handshake does not happen here: `/internal/*` sits behind the control plane's sidecar,
/// which verifies the caller's certificate against the internal CA and forwards its SHA-256
/// fingerprint. Pinning that fingerprint keeps the shared secret as a second gate instead of
/// replacing it, so a leaked secret alone no longer opens the write surface.
fn require_client_cert(state: &Arc<AppState>, headers: &HeaderMap) -> Result<(), ApiError> {
    let presented = headers
        .get("x-client-cert-sha256")
        .and_then(|value| value.to_str().ok());
    check_pinned_cert(&state.config.internal_client_cert_sha256, presented)
}

/// The decision itself, separated from the state so it can be tested without one.
///
/// An empty pin list means "not configured", which is the documented development default: the shared
/// secret is then the only gate. Once a fingerprint is pinned, a request that presents none, or one
/// that is not in the list, is refused — the comparison is case-insensitive because fingerprints are
/// written in both cases by the tooling that produces them.
fn check_pinned_cert(pinned: &[String], presented: Option<&str>) -> Result<(), ApiError> {
    if pinned.is_empty() {
        return Ok(());
    }
    let presented = presented
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    if presented.is_empty() {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "internal client certificate is required",
        ));
    }
    if !pinned
        .iter()
        .any(|candidate| const_eq(candidate.as_bytes(), presented.as_bytes()))
    {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "internal client certificate is not trusted",
        ));
    }
    Ok(())
}
fn require_secret(state: &Arc<AppState>, headers: &HeaderMap) -> Result<(), ApiError> {
    let supplied = headers
        .get("x-monaca-internal-secret")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    if !const_eq(supplied.as_bytes(), state.config.internal_secret.as_bytes()) {
        return Err(ApiError::problem(
            kinds::UNAUTHORIZED,
            "internal authentication failed",
        ));
    }
    Ok(())
}

fn const_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Authenticate `/internal/*` **before** any path, query or JSON extractor runs.
///
/// Every internal handler takes this as its first extractor. Axum runs parts extractors in
/// argument order and the body extractor last, so an unauthenticated POST with a malformed body is
/// `401`, not `422` — the route's shape stays hidden. A router-wide middleware would also wrap
/// unrelated routes after the internal router is merged, which is why this is an extractor.
pub struct InternalAuth;

impl FromRequestParts<Arc<AppState>> for InternalAuth {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        require_secret(state, &parts.headers)?;
        require_client_cert(state, &parts.headers)?;
        Ok(Self)
    }
}

/// `POST /internal/audit`.
pub async fn append_audit(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Json(body): Json<AuditBody>,
) -> Result<Response, ApiError> {
    // Gateway attribution uses the verified token's typed IDs. Keep slug support for older
    // internal clients, but never trust an arbitrary request tenant over the authenticated caller.
    let tenant = match TenantId::parse(&body.tenant) {
        Ok(id) => {
            let tenant = state.store.tenant_by_id(id.uuid()).await?;
            if !tenant.is_active() {
                return Err(ApiError::problem(kinds::NOT_FOUND, "tenant is not active"));
            }
            tenant
        }
        Err(_) => state.tenant(&body.tenant).await?,
    };
    let org = match OrgId::parse(&body.org) {
        Ok(id) => {
            let org = state.store.org_by_id(&tenant, id).await?;
            if org.state != "active" {
                return Err(ApiError::problem(
                    kinds::NOT_FOUND,
                    "organization is not active",
                ));
            }
            org
        }
        Err(_) => state.store.org_by_slug(&tenant, &body.org).await?,
    };
    let ctx = org.ctx(&tenant);

    let mut tx = state.store.begin_org(&ctx).await?;
    let chain = state
        .store
        .audit_append(&mut *tx, &ctx.schema_name, &body.event)
        .await?;
    tx.commit().await?;

    Ok((
        StatusCode::CREATED,
        Json(json!({
            "seq": chain.seq,
            "hash": monaca_audit::hash_hex(&chain.hash),
        })),
    )
        .into_response())
}

/// The query of `GET /internal/audit`.
#[derive(Debug, Deserialize)]
pub struct TenantAuditQuery {
    /// Tenant slug.
    pub tenant: String,
    /// Optional §8.1 action filter.
    pub action: Option<String>,
    /// Page size, clamped to 1–200.
    pub limit: Option<i64>,
    /// Return events older than this `seq`.
    pub before: Option<i64>,
}

/// `GET /internal/audit` — the tenant chain, for the dev walk-through.
///
/// §8.1 puts tenant-level writes (email templates, sign-in experience, copy) on the tenant chain,
/// which has no management-API reader. The acceptance script proves those writes land here; a
/// production deployment would surface the same rows through an admin view.
pub async fn tenant_audit(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Query(query): Query<TenantAuditQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = state.tenant(&query.tenant).await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);

    let mut tx = state.store.begin_tenant(&tenant).await?;
    let rows = state
        .store
        .audit_list(
            &mut *tx,
            "tenant",
            limit,
            query.before,
            None,
            None,
            query.action.as_deref(),
        )
        .await?;
    let head = state.store.audit_head(&mut *tx, "tenant").await?;
    tx.rollback().await?;

    let next = if rows.len() as i64 == limit {
        rows.last().map(|row| row.seq)
    } else {
        None
    };
    let items: Vec<Value> = rows.iter().map(crate::management::audit_json).collect();
    Ok(Json(json!({
        "items": items,
        "next": next,
        "head": { "seq": head.seq, "hash": monaca_audit::hash_hex(&head.hash) },
    })))
}

/// `GET /internal/tenants` — active tenant metadata for trusted gateway verifiers.
/// Only the public slug and issuer are returned; database names, cluster details and PII stay
/// behind the control plane boundary.
pub async fn active_tenants(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, ApiError> {
    let tenants = state
        .store
        .tenants()
        .await?
        .into_iter()
        .filter(|tenant| tenant.is_active())
        .map(|tenant| json!({ "slug": tenant.slug, "issuer": tenant.issuer }))
        .collect::<Vec<_>>();
    Ok(Json(json!({ "tenants": tenants })))
}

/// `GET /internal/tenants/{slug}/jwks`.
pub async fn tenant_jwks(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tenant = state.tenant(&slug).await?;
    Ok(Json(json!({ "keys": state.jwks(&tenant).await? })))
}

/// `GET /internal/tenants/{slug}/issuer`.
pub async fn tenant_issuer(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let tenant = state.tenant(&slug).await?;
    Ok(Json(json!({
        "issuer": tenant.issuer,
        "audiences": [state.config.management_audience()],
    })))
}

/// The query of `GET /internal/mail`.
#[derive(Debug, Deserialize)]
pub struct MailQuery {
    /// Tenant slug.
    pub tenant: String,
    /// The recipient address to look up.
    pub to: String,
    /// Optional `sign_up` | `sign_in` | `password_reset` filter.
    pub purpose: Option<String>,
}

/// `GET /internal/mail` — the newest dev mail addressed to an address.
///
/// §6.3: a production deployment would hand these rows to a relay; in M0 and the acceptance run
/// they are read back here, which is what lets `scripts/e2e/skeleton.ts` finish a verification
/// flow without an SMTP server. The payload contains the verification code in plaintext, so the
/// route is mounted only when `MONACA_ENV` is not `prod` (`routes::internal_routes`).
pub async fn latest_mail(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Query(query): Query<MailQuery>,
) -> Result<Json<Value>, ApiError> {
    let tenant = state.tenant(&query.tenant).await?;
    let payload = state
        .store
        .outbox_mail_latest(&tenant, &query.to, query.purpose.as_deref())
        .await?
        .ok_or_else(|| ApiError::problem(kinds::NOT_FOUND, "no mail for that address"))?;
    Ok(Json(json!({
        "to": query.to,
        "topic": topics::MAIL,
        "payload": payload,
    })))
}

/// `GET /internal/health`.
pub async fn health(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
) -> Result<Json<Value>, ApiError> {
    sqlx::query("SELECT 1")
        .execute(state.store.control())
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(json!({ "status": "ok", "db": "ok" })))
}

#[cfg(test)]
mod tests {
    use super::check_pinned_cert;

    const PIN: &str = "00aa11bb22cc33dd44ee55ff6677889900aa11bb22cc33dd44ee55ff66778899";

    fn pinned() -> Vec<String> {
        vec![PIN.to_owned()]
    }

    /// The documented default: nothing pinned, so the shared secret is the only gate.
    #[test]
    fn an_unconfigured_pin_list_allows_everything() {
        assert!(check_pinned_cert(&[], None).is_ok());
        assert!(check_pinned_cert(&[], Some("whatever")).is_ok());
    }

    /// A pinned deployment refuses a request that carries no fingerprint — a leaked secret alone
    /// must not be enough, which is the whole point of R11-05.
    #[test]
    fn a_pinned_deployment_refuses_a_missing_fingerprint() {
        assert!(check_pinned_cert(&pinned(), None).is_err());
        assert!(check_pinned_cert(&pinned(), Some("   ")).is_err());
    }

    #[test]
    fn a_pinned_deployment_accepts_its_own_fingerprint_in_either_case() {
        assert!(check_pinned_cert(&pinned(), Some(PIN)).is_ok());
        assert!(check_pinned_cert(&pinned(), Some(&PIN.to_uppercase())).is_ok());
        assert!(check_pinned_cert(&pinned(), Some(&format!("  {PIN}  "))).is_ok());
    }

    #[test]
    fn a_pinned_deployment_refuses_another_fingerprint() {
        let other = "11".repeat(32);
        assert!(check_pinned_cert(&pinned(), Some(&other)).is_err());
    }

    /// Two fingerprints are allowed because a rotation has to overlap: the old certificate must
    /// keep working while the new one is rolled out.
    #[test]
    fn either_of_two_pinned_fingerprints_opens_the_surface() {
        let second = "22".repeat(32);
        let both = vec![PIN.to_owned(), second.clone()];
        assert!(check_pinned_cert(&both, Some(PIN)).is_ok());
        assert!(check_pinned_cert(&both, Some(&second)).is_ok());
    }
}
