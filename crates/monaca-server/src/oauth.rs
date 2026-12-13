//! The OAuth 2.0 resource endpoints — UserInfo, introspection, revocation and PAR.
//!
//! These are the endpoints a *resource* talks to, as opposed to `protocol.rs` which is the
//! browser-facing flow. Two rules shape the module:
//!
//! - the token endpoints authenticate the *client* (`client_secret_basic`, `client_secret_post`,
//!   `private_key_jwt`), reusing [`crate::protocol::authenticate_client`] so the four auth methods
//!   stay in one place;
//! - a rejected caller is answered per RFC 6750 (`WWW-Authenticate: Bearer`), not with an RFC 9457
//!   problem document.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::{Form, Json};
use monaca_oidc::{AuthorizeParams, DpopProof, TokenErrorCode, UserInfoClaims, scope_subset};
use monaca_store::{ClientRow, TenantRow};
use monaca_types::{AccountId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::error::ApiError;
use crate::protocol::{authenticate_client, basic_auth, client_id_from_assertion, sha256_hex};
use crate::state::AppState;

/// `GET /t/{tenant}/oauth2/userinfo` — OpenID Connect Core §5.3.
pub async fn userinfo(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let tenant = state.tenant(&tenant_slug).await?;
    let token = resource_token(&headers)?;

    let jwks = state.jwks(&tenant).await?;
    let claims = monaca_crypto::verify_jws(token, &jwks, "at+jwt")
        .map_err(|err| ApiError::bearer(401, "invalid_token", err.to_string()))?;

    if claims.get("iss").and_then(Value::as_str) != Some(tenant.issuer.as_str()) {
        return Err(ApiError::bearer(
            401,
            "invalid_token",
            "the token was issued by another tenant",
        ));
    }

    let jti = token_jti(&claims)
        .ok_or_else(|| ApiError::bearer(401, "invalid_token", "the token has no usable `jti`"))?;
    if state.store.access_token_revoked(&tenant, jti).await? {
        state.metrics.record_revoked("userinfo");
        return Err(ApiError::bearer(
            401,
            "invalid_token",
            "the token was revoked",
        ));
    }

    // Access tokens carry no client id, so this endpoint has the tenant-wide layer only.
    state.enforce_rate_limit(&tenant, "userinfo", None).await?;

    // The token has to be meant for this endpoint. Checking only the issuer accepts a token that was
    // minted for some other resource, which is the resource-boundary confusion every other
    // deployment of this protocol has had to learn about the hard way.
    if !audience_allows_userinfo(&state, &tenant, &claims) {
        return Err(ApiError::bearer(
            401,
            "invalid_token",
            "the token was not issued for this endpoint",
        ));
    }

    // RFC 8705 §3: a certificate-bound token is usable only from the connection that holds the
    // certificate. The header was written by the terminator and sanitised before this handler, so a
    // missing or different fingerprint means this is not that connection.
    // A claim that is present but not a string is not "no binding": it is a token we cannot
    // interpret, and skipping the check would turn a malformed claim into a bypass.
    let bound_certificate = match claims.get("cnf").and_then(|cnf| cnf.get("x5t#S256")) {
        None => None,
        Some(Value::String(value)) if !value.trim().is_empty() => Some(value.clone()),
        Some(_) => {
            return Err(ApiError::bearer(
                401,
                "invalid_token",
                "the token's certificate binding is malformed",
            ));
        }
    };
    if let Some(expected) = bound_certificate {
        let presented = headers
            .get("x-client-cert-sha256")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.trim().to_ascii_lowercase());
        if presented.as_deref() != Some(expected.trim().to_ascii_lowercase().as_str()) {
            return Err(ApiError::bearer(
                401,
                "invalid_token",
                "the token is bound to a certificate this connection does not hold",
            ));
        }
    }

    // RFC 9449 §7.1: a token bound with `cnf.jkt` is only usable with a proof for the same key,
    // and the proof's `ath` must hash this very token.
    let bound = claims
        .get("cnf")
        .and_then(|cnf| cnf.get("jkt"))
        .and_then(Value::as_str);
    if bound.is_some() {
        let url = state.config.userinfo_endpoint(&tenant.slug);
        let proof = verify_resource_proof(&state, &tenant, &headers, "GET", &url, token).await?;
        monaca_oidc::check_binding(bound, proof.as_ref())
            .map_err(|err| ApiError::bearer(401, "invalid_token", err.to_string()))?;
    }

    let scopes = token_scopes(&claims);
    if !scopes.iter().any(|scope| scope == "openid") {
        return Err(ApiError::bearer(
            403,
            "insufficient_scope",
            "the token does not carry the `openid` scope",
        ));
    }

    let sub = claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| ApiError::bearer(401, "invalid_token", "the token has no `sub`"))?;
    let account_id = AccountId::parse(sub).map_err(|_| {
        ApiError::bearer(401, "invalid_token", "the token subject is not an account")
    })?;
    // One primary-key row answers the account state, the rendered profile fields and the session
    // liveness; `userinfo` does not consult the revoked-`jti` list (that is `/v1`'s and
    // introspection's job), so no revocation join is needed here.
    let session_id = claims
        .get("sid")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let live = state
        .store
        .account_liveness(&tenant, account_id, session_id, None)
        .await?
        .ok_or_else(|| ApiError::bearer(401, "invalid_token", "the account no longer exists"))?;
    if live.state != "active" {
        return Err(ApiError::bearer(
            401,
            "invalid_token",
            "the account is not active",
        ));
    }
    // A token minted by a session dies with that session: the console kick must invalidate the
    // access token immediately, not wait for its `exp`.
    if !live.session_live {
        return Err(ApiError::bearer(
            401,
            "invalid_token",
            "the session was revoked",
        ));
    }

    let body = UserInfoClaims {
        sub: account_id.to_typed_string(),
        name: scopes
            .iter()
            .any(|scope| scope == "profile")
            .then(|| live.display_name.clone()),
        picture: scopes
            .iter()
            .any(|scope| scope == "profile")
            .then(|| live.avatar_url.clone())
            .flatten(),
        email: scopes
            .iter()
            .any(|scope| scope == "email")
            .then(|| live.primary_email.clone()),
        // Published from the identifier's verification timestamp, not from the scope. A scope says
        // what the client asked for; it says nothing about whether anyone proved the address, and
        // treating the two as the same is how a relying party ends up trusting an unverified email.
        email_verified: match scopes.iter().any(|scope| scope == "email") {
            true => Some(
                state
                    .store
                    .primary_email_verified(&tenant, account_id)
                    .await?,
            ),
            false => None,
        },
        // A verified phone identifier is published only when the client asked for the `phone`
        // scope, mirroring how `email` is gated (ADR-0005 §6).
        phone_number: if scopes.iter().any(|scope| scope == "phone") {
            state.store.account_phone(&tenant, account_id).await?
        } else {
            None
        },
    };
    Ok(Json(body.to_json()).into_response())
}

/// Whether the token's `aud` names something this endpoint answers to.
///
/// The audience is the resource the token is for. This deployment mints three shapes: the tenant
/// issuer (an OpenID Connect token meant for this tenant), the management audience (the `/v1`
/// surface) and the UserInfo endpoint itself. Anything else — a token minted for another tenant's
/// resource server, or for an audience nobody defined — is refused rather than allowed by default.
fn audience_allows_userinfo(
    state: &std::sync::Arc<AppState>,
    tenant: &TenantRow,
    claims: &Value,
) -> bool {
    // Three audiences, each for a real token this deployment mints: the tenant issuer (an OIDC token
    // for this tenant), the UserInfo endpoint itself, and the management audience — because a
    // console session belonging to a tenant administrator is minted with it (see the token endpoint:
    // a scope containing monaca:admin picks that audience). Dropping the third one looks stricter and
    // is simply wrong: it refuses the product's own browser session. Anything else — another
    // tenant's resource, an audience nobody defined — is still refused rather than allowed.
    let allowed: Vec<String> = [
        tenant.issuer.clone(),
        state.config.userinfo_endpoint(&tenant.slug),
        state.config.management_audience(),
    ]
    .into_iter()
    .filter(|value| !value.trim().is_empty())
    .collect();
    match claims.get("aud") {
        Some(Value::String(audience)) => allowed.iter().any(|value| value == audience),
        Some(Value::Array(audiences)) => audiences
            .iter()
            .filter_map(Value::as_str)
            .any(|audience| allowed.iter().any(|value| value == audience)),
        _ => false,
    }
}

/// The introspection body — RFC 7662 §2.1.
#[derive(Debug, Deserialize)]
pub struct IntrospectForm {
    /// The token to inspect.
    pub token: Option<String>,
    /// `access_token` | `refresh_token`; a hint only.
    pub token_type_hint: Option<String>,
    /// The client's protocol id, when not sent with HTTP Basic.
    pub client_id: Option<String>,
    /// The `client_secret_post` secret.
    pub client_secret: Option<String>,
    /// The `private_key_jwt` assertion.
    pub client_assertion: Option<String>,
}

/// `POST /t/{tenant}/oauth2/introspect` — RFC 7662.
pub async fn introspect(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> Result<Json<Value>, ApiError> {
    let tenant = state.tenant(&tenant_slug).await?;
    let endpoint = state.config.introspection_endpoint(&tenant.slug);
    let client = authenticate_request_client(
        &state,
        &tenant,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        form.client_assertion.as_deref(),
        &endpoint,
    )
    .await?;

    let token = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::token(TokenErrorCode::InvalidRequest, "`token` is required"))?;
    let hash = sha256_hex(token);

    // RFC 7662 §2.2: not every token is a JWT, so try the opaque refresh store first when the
    // caller did not say it holds an access token.
    if form.token_type_hint.as_deref() != Some("access_token")
        && let Some(body) = introspect_refresh(&state, &tenant, &client, &hash).await?
    {
        return Ok(Json(body));
    }

    if let Some(body) = introspect_access(&state, &tenant, token).await? {
        return Ok(Json(body));
    }

    Ok(Json(json!({ "active": false })))
}

/// `POST /t/{tenant}/oauth2/revoke` — RFC 7009.
///
/// Always answers `200`, even for an unknown token: the RFC forbids an endpoint that tells a caller
/// whether a token it does not own exists. Authentication failures still surface as `401`.
pub async fn revoke(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<IntrospectForm>,
) -> Result<Response, ApiError> {
    let tenant = state.tenant(&tenant_slug).await?;
    let endpoint = state.config.revocation_endpoint(&tenant.slug);
    let _client = authenticate_request_client(
        &state,
        &tenant,
        &headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
        form.client_assertion.as_deref(),
        &endpoint,
    )
    .await?;

    let token = form
        .token
        .as_deref()
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(|| ApiError::token(TokenErrorCode::InvalidRequest, "`token` is required"))?;

    // A refresh token revokes its whole rotation family; a revoked ancestor is what reuse
    // detection looks for, so revoking one link on purpose must not leave the rest alive.
    let hash = sha256_hex(token);
    if let Some(row) = state.store.refresh_by_hash(&tenant, &hash).await? {
        let family = row.family_id.unwrap_or(row.id);
        state.store.revoke_refresh_family(&tenant, family).await?;
        return Ok(StatusCode::OK.into_response());
    }

    // An access token is a JWT; recording its `jti` is enough because every verifier consults the
    // revoked list (see `userinfo`, and the management API's verifier).
    let jwks = state.jwks(&tenant).await?;
    if let Ok(claims) = monaca_crypto::verify_jws(token, &jwks, "at+jwt")
        && let Some(jti) = token_jti(&claims)
    {
        let expires_at = claims
            .get("exp")
            .and_then(Value::as_i64)
            .and_then(|exp| OffsetDateTime::from_unix_timestamp(exp).ok())
            .unwrap_or_else(|| state.now());
        state
            .store
            .revoke_access_token(&tenant, jti, expires_at)
            .await?;
    }

    Ok(StatusCode::OK.into_response())
}

/// `POST /t/{tenant}/oauth2/par` — RFC 9126.
///
/// The pushed request is validated exactly like an inline authorize request, then stored under a
/// hash of the `request_uri` it returns. `authorize` redeems it and re-validates, so the two
/// endpoints cannot drift.
pub async fn par(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Response, ApiError> {
    let tenant = state.tenant(&tenant_slug).await?;
    let endpoint = state.config.par_endpoint(&tenant.slug);
    let client = authenticate_request_client(
        &state,
        &tenant,
        &headers,
        form.get("client_id").map(String::as_str),
        form.get("client_secret").map(String::as_str),
        form.get("client_assertion").map(String::as_str),
        &endpoint,
    )
    .await?;

    // Every parameter is a string in the form; `AuthorizeParams` is the same shape the inline
    // endpoint reads, so one deserialize step is enough.
    let raw = Value::Object(
        form.iter()
            .map(|(name, value)| (name.clone(), Value::String(value.clone())))
            .collect(),
    );
    let params: AuthorizeParams = serde_json::from_value(raw).map_err(|_| {
        ApiError::token(
            TokenErrorCode::InvalidRequest,
            "a pushed request is malformed",
        )
    })?;

    if params
        .request_uri
        .as_deref()
        .is_some_and(|uri| !uri.trim().is_empty())
    {
        return Err(ApiError::token(
            TokenErrorCode::InvalidRequest,
            "a pushed request must not reference another `request_uri`",
        ));
    }

    let request = params
        .validate()
        .map_err(|err| ApiError::token(TokenErrorCode::InvalidRequest, err.to_string()))?;
    if request.client_id != client.client_id {
        return Err(ApiError::token(
            TokenErrorCode::InvalidRequest,
            "client_id does not match the authenticated client",
        ));
    }
    if !scope_subset(&request.scopes, &client.scopes) {
        return Err(ApiError::token(
            TokenErrorCode::InvalidScope,
            "requested scope exceeds the client's registration",
        ));
    }
    let registered = state.store.client_redirect_uris(&tenant, client.id).await?;
    if !registered.iter().any(|uri| uri == &request.redirect_uri) {
        return Err(ApiError::token(
            TokenErrorCode::InvalidRequest,
            "redirect_uri is not registered for this client",
        ));
    }

    let request_uri = format!(
        "urn:ietf:params:oauth:request_uri:{}",
        Uuid::new_v4().simple()
    );
    let hash = sha256_hex(&request_uri);
    let mut stored = params;
    stored.request_uri = None;
    stored.client_id = Some(client.client_id.clone());
    let value = serde_json::to_value(&stored).map_err(ApiError::internal)?;
    state
        .store
        .par_insert(
            &tenant,
            &hash,
            client.id,
            &value,
            state.now() + Duration::seconds(state.config.par_request_ttl.as_secs() as i64),
        )
        .await?;

    let mut response = (
        StatusCode::CREATED,
        Json(json!({
            "request_uri": request_uri,
            "expires_in": state.config.par_request_ttl.as_secs(),
        })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Read `Authorization: Bearer|DPoP <token>` and return the raw token.
fn resource_token(headers: &HeaderMap) -> Result<&str, ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| ApiError::bearer(401, "invalid_token", "the request carries no token"))?;
    let (scheme, token) = value.split_once(' ').ok_or_else(|| {
        ApiError::bearer(
            401,
            "invalid_token",
            "the authorization header is malformed",
        )
    })?;
    match scheme {
        // RFC 9449 §7.1: a DPoP-bound token is presented with the `DPoP` scheme.
        "Bearer" | "DPoP" if !token.is_empty() => Ok(token),
        _ => Err(ApiError::bearer(
            401,
            "invalid_token",
            "the authorization scheme is not Bearer or DPoP",
        )),
    }
}

/// The access token's `jti` as a UUID, when it is one.
fn token_jti(claims: &Value) -> Option<Uuid> {
    claims
        .get("jti")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok())
}

/// The `scope` claim as a set.
fn token_scopes(claims: &Value) -> Vec<String> {
    claims
        .get("scope")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

/// Resolve and authenticate the client named by Basic or the form.
async fn authenticate_request_client(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    headers: &HeaderMap,
    client_id: Option<&str>,
    client_secret: Option<&str>,
    client_assertion: Option<&str>,
    endpoint: &str,
) -> Result<ClientRow, ApiError> {
    let basic = basic_auth(headers);
    let id = match basic
        .as_ref()
        .map(|(id, _)| id.clone())
        .or_else(|| client_id.map(str::to_owned))
    {
        Some(id) => id,
        None => match client_assertion {
            Some(assertion) => client_id_from_assertion(assertion)?,
            None => {
                return Err(ApiError::token(
                    TokenErrorCode::InvalidClient,
                    "client_id is required",
                ));
            }
        },
    };
    let client = state
        .store
        .client_by_client_id(tenant, &id)
        .await?
        .ok_or_else(|| ApiError::token(TokenErrorCode::InvalidClient, "unknown client"))?;
    let secret = basic
        .as_ref()
        .map(|(_, secret)| secret.clone())
        .or_else(|| client_secret.map(str::to_owned));
    authenticate_client(
        state,
        tenant,
        &client,
        secret.as_deref(),
        client_assertion,
        endpoint,
    )
    .await?;
    Ok(client)
}

/// Introspect an opaque refresh token, if `hash` is one.
async fn introspect_refresh(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    client: &ClientRow,
    hash: &str,
) -> Result<Option<Value>, ApiError> {
    let Some(row) = state.store.refresh_by_hash(tenant, hash).await? else {
        return Ok(None);
    };
    if row.client_id != client.id || row.revoked_at.is_some() || row.expires_at <= state.now() {
        return Ok(Some(json!({ "active": false })));
    }
    if let Some(session_id) = row.session_id
        && !state.store.session_is_active(tenant, session_id).await?
    {
        return Ok(Some(json!({ "active": false })));
    }
    Ok(Some(json!({
        "active": true,
        "token_type": "refresh_token",
        "scope": row.scope.join(" "),
        "client_id": client.client_id,
        "sub": AccountId::from_uuid(row.account_id).to_typed_string(),
        "exp": row.expires_at.unix_timestamp(),
        "iat": row.created_at.unix_timestamp(),
    })))
}

/// Introspect a self-contained access token.
async fn introspect_access(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    token: &str,
) -> Result<Option<Value>, ApiError> {
    let jwks = state.jwks(tenant).await?;
    let Ok(claims) = monaca_crypto::verify_jws(token, &jwks, "at+jwt") else {
        return Ok(None);
    };
    let Some(jti) = token_jti(&claims) else {
        return Ok(None);
    };

    // A self-contained token is only live while its account is active, its `jti` is not revoked
    // and the session that minted it is still live; introspection must say so, or a resource would
    // trust a token the console already withdrew. The account answers come from one primary-key
    // row; automation tokens have no account row and fall back to the `jti` list.
    let account_id = claims
        .get("sub")
        .and_then(Value::as_str)
        .and_then(|raw| AccountId::parse(raw).ok());
    if let Some(account_id) = account_id {
        let session_id = claims
            .get("sid")
            .and_then(Value::as_str)
            .and_then(|raw| Uuid::parse_str(raw).ok());
        let live = state
            .store
            .account_liveness(tenant, account_id, session_id, Some(jti))
            .await?;
        if live.is_none_or(|row| row.state != "active" || !row.session_live || row.token_revoked) {
            return Ok(Some(json!({ "active": false })));
        }
    } else if state.store.access_token_revoked(tenant, jti).await? {
        return Ok(Some(json!({ "active": false })));
    }

    let token_type = if claims.get("cnf").is_some() {
        "DPoP"
    } else {
        "Bearer"
    };
    let mut body = json!({
        "active": true,
        "token_type": token_type,
        "scope": token_scopes(&claims).join(" "),
        "sub": claims.get("sub").cloned().unwrap_or(Value::Null),
        "iss": claims.get("iss").cloned().unwrap_or(Value::Null),
        "aud": claims.get("aud").cloned().unwrap_or(Value::Null),
        "exp": claims.get("exp").cloned().unwrap_or(Value::Null),
        "iat": claims.get("iat").cloned().unwrap_or(Value::Null),
        "jti": claims.get("jti").cloned().unwrap_or(Value::Null),
        "tid": claims.get("tid").cloned().unwrap_or(Value::Null),
        "org": claims.get("org").cloned().unwrap_or(Value::Null),
    });
    if let Some(cnf) = claims.get("cnf") {
        body["cnf"] = cnf.clone();
    }
    Ok(Some(body))
}

/// Verify the `DPoP` header against a resource request and record its `jti`.
pub(crate) async fn verify_resource_proof(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    headers: &HeaderMap,
    method: &str,
    url: &str,
    access_token: &str,
) -> Result<Option<DpopProof>, ApiError> {
    let Some(raw) = headers.get("dpop").and_then(|value| value.to_str().ok()) else {
        return Ok(None);
    };
    let proof = monaca_oidc::verify_proof(
        raw,
        method,
        url,
        Some(access_token),
        state.now().unix_timestamp(),
    )
    .map_err(|err| ApiError::bearer(401, "invalid_dpop_proof", err.to_string()))?;

    let expires_at = state.now() + Duration::seconds(monaca_oidc::PROOF_WINDOW_SECS);
    if !state
        .store
        .dpop_replay_add(tenant, &proof.jti, expires_at)
        .await?
    {
        return Err(ApiError::bearer(
            401,
            "invalid_dpop_proof",
            "the DPoP proof was already used",
        ));
    }
    Ok(Some(proof))
}
