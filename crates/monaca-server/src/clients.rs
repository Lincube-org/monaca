//! Application management — §6.2.
//!
//! An application is a `tenant.clients` row plus its registered redirect URIs. The protocol
//! `client_id` is chosen by the administrator because it appears in every authorize URL; the row
//! id (`cli_…`) is what this API addresses. A confidential client's secret is generated here,
//! returned exactly once, and stored as an argon2 PHC string — the plaintext exists nowhere else.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::{encode_base64url, generate_challenge, hash_password};
use monaca_oidc::{GrantType, is_absolute_http_url, valid_scope};
use monaca_store::{ClientAccessRuleRow, ClientRow, NewClientAccessRule, TenantRow};
use monaca_types::{
    AccountId, ClientAccessRuleId, ClientId, EventId, GroupId, OrgId, RoleId, TypedId,
};
use serde::Deserialize;
use serde_json::json;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::management::{
    MONACA_ADMIN_CLIENT_ID, ManagementAccess, ManagementFamily, authorize_admin_family, ts,
    validate_custom_css,
};
use crate::schemas::{ClientList, ClientSecretView, ClientView, CreatedClientView};
use crate::state::AppState;

/// The body of `POST /v1/clients`.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct CreateClientBody {
    /// The protocol id that appears in authorize URLs.
    pub client_id: String,
    /// Human-readable application name.
    pub name: String,
    /// `public` (no secret, PKCE only) or `confidential` (`client_secret_basic`).
    pub kind: String,
    /// Where authorization codes may be sent.
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    /// RP-initiated-logout targets.
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// Scopes this application may ask for.
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub grant_types: Option<Vec<String>>,
    /// Browser origins that may call the tenant's protocol endpoints from this application.
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    /// Where a back-channel logout token is POSTed (R1-04). Absolute http(s), no fragment.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// A third-party application must show the consent screen.
    #[serde(default)]
    pub is_third_party: bool,
    /// The one method a caller may choose: `tls_client_auth` (R1-08, ADR 0018), which needs no
    /// secret. Every other method follows from `kind` and is ignored here.
    #[serde(default)]
    pub token_auth_method: Option<String>,
    /// The pinned SHA-256 of the client's certificate, required with `tls_client_auth`.
    #[serde(default)]
    pub tls_client_cert_sha256: Option<String>,
    /// Application CSS for the hosted page.
    ///
    /// Settable at creation, not only by a follow-up PATCH: an application that ships with its own
    /// look is the normal case, and forcing two round trips meant a client created for its styling
    /// silently had none.
    pub custom_css: Option<String>,
}

/// Validate a client's `jwks` — RFC 7517 (R1-07).
///
/// A key set with no usable entry would leave the client unable to authenticate at all, so it is
/// refused rather than stored; an explicitly empty `keys` array is the way to clear a registration.
fn normalise_client_jwks(raw: &serde_json::Value) -> Result<Option<serde_json::Value>, ApiError> {
    let Some(keys) = raw.get("keys").and_then(serde_json::Value::as_array) else {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "jwks must be an object with a `keys` array",
        ));
    };
    if keys.is_empty() {
        return Ok(None);
    }
    for key in keys {
        if key.get("kty").and_then(serde_json::Value::as_str).is_none() {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "every jwks key must carry `kty`",
            ));
        }
    }
    Ok(Some(raw.clone()))
}
/// The body of `PATCH /v1/clients/{client}`; absent fields are left alone.
#[derive(Debug, Deserialize, utoipa::ToSchema)]
pub struct UpdateClientBody {
    /// New display name.
    pub name: Option<String>,
    /// Replacement back-channel logout URI; the empty string clears it (R1-04).
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// Replacement redirect URIs (an empty array clears them).
    pub redirect_uris: Option<Vec<String>>,
    /// Replacement RP-initiated-logout targets.
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// Replacement scope set.
    pub scopes: Option<Vec<String>>,
    /// Replacement OAuth grant types.
    pub grant_types: Option<Vec<String>>,
    /// Replacement CORS origins (an empty array clears them).
    pub cors_allowed_origins: Option<Vec<String>>,
    /// Application CSS for the hosted page; an empty string clears it.
    pub custom_css: Option<String>,
    /// RFC 7517 key set for `private_key_jwt` and signed request objects (R1-07). An empty
    /// `{"keys":[]}` clears the registration; absent leaves it alone.
    #[serde(default)]
    pub jwks: Option<serde_json::Value>,
    /// Pinned TLS certificate fingerprint for `tls_client_auth` (R1-08), 64 hex characters. An
    /// empty string clears the pin; absent leaves it alone.
    #[serde(default)]
    pub tls_client_cert_sha256: Option<String>,
}

/// `POST /v1/clients` — register an application.
#[utoipa::path(
    post,
    path = "/v1/clients",
    tag = "management",
    summary = "Create an application",
    request_body = CreateClientBody,
    responses(
        (status = 201, description = "The created application and its one-time secret.", body = CreatedClientView),
        (status = 400, description = "The client id, kind, URI, scope or origin is invalid."),
        (status = 409, description = "The client id is already registered.")
    )
)]
pub async fn create_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<CreateClientBody>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Clients,
    )
    .await?;

    let client_id = body.client_id.trim();
    if !valid_client_id(client_id) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "client_id must be 2-32 characters of lowercase letters, digits or `-`, not starting or ending with `-`",
        ));
    }
    let name = body.name.trim();
    if name.is_empty() || name.len() > 80 {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "name must be 1-80 characters",
        ));
    }
    let (token_auth_method, secret) = match body.kind.as_str() {
        "public" => ("none", None),
        "confidential" if body.token_auth_method.as_deref() == Some("tls_client_auth") => {
            // RFC 8705: the certificate is the credential, so there is no secret. Registering one
            // would give the client two ways in, and the weaker one would become the way in.
            if body
                .tls_client_cert_sha256
                .as_deref()
                .unwrap_or("")
                .trim()
                .is_empty()
            {
                return Err(ApiError::problem(
                    kinds::INVALID_REQUEST,
                    "a tls_client_auth client must be registered with tls_client_cert_sha256",
                ));
            }
            ("tls_client_auth", None)
        }
        "confidential" => {
            let secret = generate_client_secret();
            let phc = hash_password(secret.clone(), state.argon)
                .await
                .map_err(ApiError::internal)?;
            ("client_secret_basic", Some((secret, phc)))
        }
        _ => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "kind must be `public` or `confidential`",
            ));
        }
    };

    let scopes = normalise_scopes(&body.scopes)?;
    validate_client_management_scopes(admin.access, client_id, &body.kind, &scopes)?;
    let grant_types = body.grant_types.clone().unwrap_or_else(|| {
        if client_id == MONACA_ADMIN_CLIENT_ID {
            vec!["client_credentials".to_owned()]
        } else if body.kind == "confidential" {
            vec![
                "authorization_code".to_owned(),
                "refresh_token".to_owned(),
                "client_credentials".to_owned(),
            ]
        } else {
            vec!["authorization_code".to_owned(), "refresh_token".to_owned()]
        }
    });
    validate_client_grant_types(&grant_types, client_id, &body.kind)?;
    let redirect_uris = normalise_uris(&body.redirect_uris, "redirect_uris")?;
    let post_logout_redirect_uris =
        normalise_uris(&body.post_logout_redirect_uris, "post_logout_redirect_uris")?;
    let cors_allowed_origins = normalise_origins(&body.cors_allowed_origins)?;
    let backchannel_logout = body
        .backchannel_logout_uri
        .as_deref()
        .map(normalise_backchannel_uri)
        .transpose()?
        .flatten();
    if state.config.production
        && backchannel_logout
            .as_deref()
            .is_some_and(|url| !crate::outbound::is_https(url))
    {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "backchannel_logout_uri must use https in production",
        ));
    }
    let custom_css = match body.custom_css.as_deref() {
        Some(css) => {
            let css = css.trim();
            validate_custom_css(css)?;
            Some(css.to_owned())
        }
        None => None,
    };

    // The row and its event are one transaction; the pin and the back-channel URI follow as
    // idempotent updates keyed by the row id.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.created".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "client_id": client_id,
            "name": name,
            "kind": body.kind,
            "is_third_party": body.is_third_party,
        }),
    };
    let row = state
        .store
        .insert_client_audited(
            &tenant,
            client_id,
            name,
            &body.kind,
            secret.as_ref().map(|(_, phc)| phc.as_str()),
            token_auth_method,
            &scopes,
            &grant_types,
            &redirect_uris,
            &post_logout_redirect_uris,
            &cors_allowed_origins,
            body.is_third_party,
            custom_css.as_deref(),
            &event,
        )
        .await?;
    state.invalidate_cors_origins(&tenant).await;

    // R1-08. The pin and the method move together (`set_client_tls_cert` writes both), which is
    // why this cannot be part of the INSERT: a row with a fingerprint but the default method would
    // ignore its certificate.
    if let Some(pin) = body
        .tls_client_cert_sha256
        .as_deref()
        .map(str::trim)
        .filter(|pin| !pin.is_empty())
    {
        state
            .store
            .set_client_tls_cert(&tenant, row.id, Some(pin))
            .await?;
    }

    // R1-04. Written after the row exists because the endpoint is keyed by the client's row id:
    // a client created without one can still be given one later, and a URI without a client would
    // be an endpoint nothing could ever be logged out of.
    if let Some(uri) = backchannel_logout.as_deref() {
        state
            .store
            .set_client_backchannel_logout(&tenant, row.id, Some(uri))
            .await?;
    }

    state.audit_after_commit(&tenant, &event).await;

    let view = client_json(
        &row,
        &redirect_uris,
        &post_logout_redirect_uris,
        backchannel_logout.as_deref(),
    );
    let created = CreatedClientView::from_view(view, secret.map(|(secret, _)| secret));
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

/// `GET /v1/clients` — every application in the tenant.
#[derive(Debug, Deserialize, utoipa::IntoParams)]
pub struct ClientListQuery {
    /// Page size, default 50, maximum 200.
    pub limit: Option<i64>,
    /// The `cli_…` id returned by the previous page.
    pub cursor: Option<String>,
}

/// `GET /v1/clients` — one bounded page of applications.
#[utoipa::path(
    get,
    path = "/v1/clients",
    tag = "management",
    summary = "List applications",
    params(ClientListQuery),
    responses((status = 200, description = "The applications.", body = ClientList))
)]
pub async fn list_clients(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ClientListQuery>,
) -> Result<Json<ClientList>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Clients,
    )
    .await?;
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let after = query
        .cursor
        .as_deref()
        .map(ClientId::parse)
        .transpose()
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a client cursor"))?
        .map(|cursor| cursor.as_uuid());
    let mut rows = state
        .store
        .clients_after(&tenant, after, limit + 1)
        .await?;
    let has_more = rows.len() as i64 > limit;
    rows.truncate(limit as usize);
    let client_ids: Vec<Uuid> = rows.iter().map(|row| row.id).collect();
    let metadata = state
        .store
        .client_redirect_metadata(&tenant, &client_ids)
        .await?;
    let mut items = Vec::with_capacity(rows.len());
    for row in &rows {
        let (redirect_uris, post_logout, backchannel) =
            metadata.get(&row.id).cloned().unwrap_or_default();
        items.push(client_json(
            row,
            &redirect_uris,
            &post_logout,
            backchannel.as_deref(),
        ));
    }
    let next = if has_more {
        rows.last()
            .map(|row| ClientId::from_uuid(row.id).to_typed_string())
    } else {
        None
    };
    Ok(Json(ClientList { items, next }))
}

/// `GET /v1/clients/{client}`.
#[utoipa::path(
    get,
    path = "/v1/clients/{client}",
    tag = "management",
    summary = "Read an application",
    params(("client" = String, Path, description = "The protocol client id or the `cli_…` id.")),
    responses(
        (status = 200, description = "The application.", body = ClientView),
        (status = 404, description = "No such application.")
    )
)]
pub async fn get_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
) -> Result<Json<ClientView>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;
    let (redirect_uris, post_logout, backchannel) = registered_uris(&state, &tenant, &row).await?;
    Ok(Json(client_json(
        &row,
        &redirect_uris,
        &post_logout,
        backchannel.as_deref(),
    )))
}

/// `PATCH /v1/clients/{client}` — rename it or replace its URIs, scopes or consent policy.
#[utoipa::path(
    patch,
    path = "/v1/clients/{client}",
    tag = "management",
    summary = "Update an application",
    params(("client" = String, Path, description = "The protocol client id or the `cli_…` id.")),
    request_body = UpdateClientBody,
    responses(
        (status = 200, description = "The updated application.", body = ClientView),
        (status = 400, description = "A URI, scope, origin or CSS value is invalid."),
        (status = 404, description = "No such application.")
    )
)]
pub async fn update_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
    Json(body): Json<UpdateClientBody>,
) -> Result<Json<ClientView>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;

    // The pin and the key set are validated here and applied inside the single update below, so a
    // PATCH that changes a credential and a name is still one transaction and one event.
    let mut tls_pin: Option<Option<String>> = None;
    let mut jwks_update: Option<Option<serde_json::Value>> = None;
    let mut backchannel_update: Option<Option<String>> = None;

    // The certificate pin is validated on its own even though it is applied with everything else:
    // it is a credential, and a malformed one must be refused before any row is touched.
    if let Some(raw) = body.tls_client_cert_sha256.as_deref() {
        let fingerprint = raw.trim().to_ascii_lowercase();
        let cleared = fingerprint.is_empty();
        let well_formed =
            fingerprint.len() == 64 && fingerprint.chars().all(|c| c.is_ascii_hexdigit());
        if !cleared && !well_formed {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "tls_client_cert_sha256 must be 64 hex characters",
            ));
        }
        tls_pin = Some(if cleared {
            None
        } else {
            Some(fingerprint.clone())
        });
    }

    let name = match body.name.as_deref().map(str::trim) {
        Some(name) if name.is_empty() || name.len() > 80 => {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "name must be 1-80 characters",
            ));
        }
        Some(name) => Some(name.to_owned()),
        None => None,
    };
    let scopes = body.scopes.as_deref().map(normalise_scopes).transpose()?;
    if let Some(scopes) = scopes.as_deref() {
        validate_client_management_scopes(admin.access, &row.client_id, &row.kind, scopes)?;
    }
    let grant_types = body
        .grant_types
        .as_ref()
        .map(|grants| {
            validate_client_grant_types(grants, &row.client_id, &row.kind)
                .map(|_| grants.as_slice())
        })
        .transpose()?;
    if grant_types.is_some()
        && row
            .scopes
            .iter()
            .any(|scope| is_privileged_management_scope(scope))
    {
        validate_client_management_scopes(admin.access, &row.client_id, &row.kind, &row.scopes)?;
    }
    let redirect_uris = body
        .redirect_uris
        .as_deref()
        .map(|uris| normalise_uris(uris, "redirect_uris"))
        .transpose()?;
    let post_logout = body
        .post_logout_redirect_uris
        .as_deref()
        .map(|uris| normalise_uris(uris, "post_logout_redirect_uris"))
        .transpose()?;
    let cors_allowed_origins = body
        .cors_allowed_origins
        .as_deref()
        .map(normalise_origins)
        .transpose()?;
    let custom_css = match body.custom_css.as_deref() {
        Some(css) => {
            let css = css.trim();
            validate_custom_css(css)?;
            Some(css.to_owned())
        }
        None => None,
    };

    // Validate and normalize the credential-bearing client fields before opening the storage
    // transaction. They must be passed to `update_client` in this same transaction, otherwise a
    // PATCH that only changes `jwks` or `backchannel_logout_uri` would silently report success
    // while dropping the requested change.
    if let Some(raw) = body.backchannel_logout_uri.as_deref() {
        let normalized = normalise_backchannel_uri(raw)?;
        if state.config.production
            && normalized
                .as_deref()
                .is_some_and(|url| !crate::outbound::is_https(url))
        {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "backchannel_logout_uri must use https in production",
            ));
        }
        backchannel_update = Some(normalized);
    }

    // R1-07: a registered key set is what makes `private_key_jwt` — and a signed request object
    // at the authorize endpoint — possible for this client.
    if let Some(raw) = body.jwks.as_ref() {
        jwks_update = Some(normalise_client_jwks(raw)?);
    }

    // The row, its redirect URIs and this event share one transaction; the TLS pin, the
    // back-channel URI and the key set are written around it by their own setters.
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.updated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "client_id": row.client_id }),
    };
    if !state
        .store
        .update_client(
            &tenant,
            row.id,
            name.as_deref(),
            scopes.as_deref(),
            grant_types,
            redirect_uris.as_deref(),
            post_logout.as_deref(),
            cors_allowed_origins.as_deref(),
            custom_css.as_deref(),
            tls_pin.as_ref().map(|pin| pin.as_deref()),
            jwks_update.as_ref().map(|keys| keys.as_ref()),
            backchannel_update.as_ref().map(|uri| uri.as_deref()),
            Some(&event),
        )
        .await?
    {
        return Err(ApiError::not_found("client"));
    }
    state.invalidate_cors_origins(&tenant).await;
    state.audit_after_commit(&tenant, &event).await;

    let updated = load_client(&state, &tenant, &client).await?;
    let (stored_redirects, stored_post_logout, stored_backchannel) =
        registered_uris(&state, &tenant, &updated).await?;
    Ok(Json(client_json(
        &updated,
        &stored_redirects,
        &stored_post_logout,
        stored_backchannel.as_deref(),
    )))
}

/// `POST /v1/clients/{client}/secret` — replace the secret; the previous one stops working.
#[utoipa::path(
    post,
    path = "/v1/clients/{client}/secret",
    tag = "management",
    summary = "Rotate an application secret",
    params(("client" = String, Path, description = "The protocol client id or the `cli_…` id.")),
    responses(
        (status = 200, description = "The new secret.", body = ClientSecretView),
        (status = 400, description = "The application is public and has no secret."),
        (status = 404, description = "No such application.")
    )
)]
pub async fn rotate_client_secret(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
) -> Result<Json<ClientSecretView>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;
    if admin.access < ManagementAccess::Full
        && (row.client_id == MONACA_ADMIN_CLIENT_ID
            || row
                .scopes
                .iter()
                .any(|scope| is_privileged_management_scope(scope)))
    {
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            "full management access is required to rotate this client secret",
        ));
    }
    if !row.secret_hash.is_some() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "a public client has no secret to rotate",
        ));
    }

    let secret = generate_client_secret();
    let phc = hash_password(secret.clone(), state.argon)
        .await
        .map_err(ApiError::internal)?;
    if !state.store.set_client_secret(&tenant, row.id, &phc).await? {
        return Err(ApiError::not_found("client"));
    }

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.secret_rotated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "client_id": row.client_id }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append client.secret_rotated audit event");
    }

    Ok(Json(ClientSecretView {
        client_id: row.client_id,
        client_secret: secret,
    }))
}

/// `DELETE /v1/clients/{client}` — remove the application with its codes and refresh tokens.
pub async fn delete_client(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;
    if !state.store.delete_client(&tenant, row.id).await? {
        return Err(ApiError::not_found("client"));
    }
    state.invalidate_cors_origins(&tenant).await;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.deleted".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "client_id": row.client_id }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append client.deleted audit event");
    }

    Ok(StatusCode::NO_CONTENT)
}

/// One allowlist entry in a `PUT …/access-rules` body (R3).
#[derive(Debug, Deserialize)]
pub struct AccessRuleBody {
    /// `account` | `role` | `org` | `org_role` | `group`.
    pub kind: String,
    /// `acc_…`, required for `account`.
    pub account_id: Option<String>,
    /// `rol_…`, required for `role` and `org_role`.
    pub role_id: Option<String>,
    /// `org_…`, required for `org`, `org_role` and `group`.
    pub org_id: Option<String>,
    /// `grp_…`, required for `group`.
    pub group_id: Option<String>,
}

/// The body of `PUT /v1/clients/{client}/access-rules`.
#[derive(Debug, Deserialize)]
pub struct ReplaceAccessRulesBody {
    /// The complete rule set; an empty list removes the restriction.
    #[serde(default)]
    pub rules: Vec<AccessRuleBody>,
}

/// `GET /v1/clients/{client}/access-rules` — the allowlist that narrows an application (R3).
pub async fn get_client_access_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;
    let rules = state.store.client_access_rules(&tenant, row.id).await?;
    Ok(Json(json!({
        "items": rules.iter().map(access_rule_json).collect::<Vec<_>>(),
    })))
}

/// `PUT /v1/clients/{client}/access-rules` — replace the allowlist atomically (R3).
///
/// An empty list is the way to remove the restriction: no rules means the application stays
/// available to every account in the tenant, exactly as it was before this endpoint existed.
pub async fn replace_client_access_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(client): Path<String>,
    Json(body): Json<ReplaceAccessRulesBody>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Clients,
    )
    .await?;
    let row = load_client(&state, &tenant, &client).await?;

    let mut rules = Vec::with_capacity(body.rules.len());
    for rule in &body.rules {
        rules.push(access_rule_input(&state, &tenant, rule).await?);
    }
    if !state
        .store
        .replace_client_access_rules(&tenant, row.id, &rules)
        .await?
    {
        return Err(ApiError::not_found("client"));
    }

    let stored = state.store.client_access_rules(&tenant, row.id).await?;
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.access_rules_updated".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        // The ids are not secrets and an administrator auditing a refusal needs them: they are what
        // explains why a given account could or could not reach the application.
        payload: json!({
            "client_id": row.client_id,
            "rules": stored.iter().map(access_rule_json).collect::<Vec<_>>(),
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append client.access_rules_updated audit event");
    }

    Ok(Json(json!({
        "items": stored.iter().map(access_rule_json).collect::<Vec<_>>(),
    })))
}

/// Render a stored rule with typed ids, the same vocabulary every other endpoint uses.
fn access_rule_json(rule: &ClientAccessRuleRow) -> serde_json::Value {
    let mut object = serde_json::Map::new();
    object.insert(
        "id".into(),
        json!(ClientAccessRuleId::from_uuid(rule.id).to_typed_string()),
    );
    object.insert("kind".into(), json!(rule.kind));
    if let Some(id) = rule.account_id {
        object.insert(
            "account_id".into(),
            json!(AccountId::from_uuid(id).to_typed_string()),
        );
    }
    if let Some(id) = rule.role_id {
        object.insert(
            "role_id".into(),
            json!(RoleId::from_uuid(id).to_typed_string()),
        );
    }
    if let Some(id) = rule.org_id {
        object.insert(
            "org_id".into(),
            json!(OrgId::from_uuid(id).to_typed_string()),
        );
    }
    if let Some(id) = rule.group_id {
        object.insert(
            "group_id".into(),
            json!(GroupId::from_uuid(id).to_typed_string()),
        );
    }
    serde_json::Value::Object(object)
}

/// Validate one submitted rule and resolve its typed ids.
///
/// Shape and existence are both checked: a rule naming a role that does not exist would silently
/// admit nobody, which reads as "the rule is broken" long after the write answered `200`.
async fn access_rule_input(
    state: &AppState,
    tenant: &TenantRow,
    rule: &AccessRuleBody,
) -> Result<NewClientAccessRule, ApiError> {
    let invalid = |detail: &str| ApiError::problem(kinds::INVALID_REQUEST, detail.to_owned());
    let parse = |raw: &Option<String>, what: &str| -> Result<Option<uuid::Uuid>, ApiError> {
        let Some(raw) = raw.as_deref().map(str::trim).filter(|raw| !raw.is_empty()) else {
            return Ok(None);
        };
        let id = match what {
            "account" => AccountId::parse(raw).map(|id| id.uuid()),
            "role" => RoleId::parse(raw).map(|id| id.uuid()),
            "org" => OrgId::parse(raw).map(|id| id.uuid()),
            _ => GroupId::parse(raw).map(|id| id.uuid()),
        }
        .map_err(|_| invalid(&format!("{what}_id is not a {what} id")))?;
        Ok(Some(id))
    };

    let account_id = parse(&rule.account_id, "account")?;
    let role_id = parse(&rule.role_id, "role")?;
    let org_id = parse(&rule.org_id, "org")?;
    let group_id = parse(&rule.group_id, "group")?;

    let (want_account, want_role, want_org, want_group) = match rule.kind.as_str() {
        "account" => (true, false, false, false),
        "role" => (false, true, false, false),
        "org" => (false, false, true, false),
        "org_role" => (false, true, true, false),
        "group" => (false, false, true, true),
        _ => {
            return Err(invalid(
                "kind must be account, role, org, org_role or group",
            ));
        }
    };
    let mismatched = (account_id.is_some() != want_account)
        || (role_id.is_some() != want_role)
        || (org_id.is_some() != want_org)
        || (group_id.is_some() != want_group);
    if mismatched {
        return Err(invalid(
            "the rule names the wrong ids for its kind: account needs account_id; role needs role_id;              org needs org_id; org_role needs org_id and role_id; group needs org_id and group_id",
        ));
    }

    if let Some(id) = account_id
        && state
            .store
            .account_by_id(tenant, AccountId::from_uuid(id))
            .await?
            .is_none()
    {
        return Err(ApiError::not_found("account"));
    }
    if let Some(id) = org_id {
        state
            .store
            .org_by_id(tenant, OrgId::from_uuid(id))
            .await
            .map_err(|_| ApiError::not_found("org"))?;
    }
    if let Some(id) = group_id
        && let Some(org) = org_id
    {
        let org_row = state
            .store
            .org_by_id(tenant, OrgId::from_uuid(org))
            .await
            .map_err(|_| ApiError::not_found("org"))?;
        if state
            .store
            .group_by_id(tenant, &org_row, id)
            .await?
            .is_none()
        {
            return Err(ApiError::not_found("group"));
        }
    }
    if let Some(id) = role_id {
        match rule.kind.as_str() {
            // The `org_role` variant names a role inside the org's schema, not a tenant role. The
            // shape check above already guaranteed `org_id` is present for this kind.
            "org_role" => {
                let org_row = state
                    .store
                    .org_by_id(tenant, OrgId::from_uuid(org_id.unwrap_or_default()))
                    .await
                    .map_err(|_| ApiError::not_found("org"))?;
                let mut tx = state.store.begin_org(&org_row.ctx(tenant)).await?;
                let roles = state.store.org_roles(&mut *tx).await?;
                tx.rollback().await?;
                if !roles.iter().any(|role| role.id == id) {
                    return Err(ApiError::not_found("org role"));
                }
            }
            _ => {
                if state.store.role_by_id(tenant, id).await?.is_none() {
                    return Err(ApiError::not_found("role"));
                }
            }
        }
    }

    Ok(NewClientAccessRule {
        kind: rule.kind.clone(),
        account_id,
        role_id,
        org_id,
        group_id,
    })
}

/// Resolve a `cli_…` path segment to its row, 404 when it is missing.
async fn load_client(
    state: &AppState,
    tenant: &TenantRow,
    client: &str,
) -> Result<ClientRow, ApiError> {
    let client_id = ClientId::parse(client)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a client id"))?;
    state
        .store
        .client_by_id(tenant, client_id.uuid())
        .await?
        .ok_or_else(|| ApiError::not_found("client"))
}

/// The URIs an application registered, in storage order (which is sorted by the database).
async fn registered_uris(
    state: &AppState,
    tenant: &TenantRow,
    row: &ClientRow,
) -> Result<(Vec<String>, Vec<String>, Option<String>), ApiError> {
    let redirect_uris = state.store.client_redirect_uris(tenant, row.id).await?;
    let post_logout = state.store.client_post_logout_uris(tenant, row.id).await?;
    let backchannel = state
        .store
        .client_backchannel_logout(tenant, row.id)
        .await?;
    Ok((redirect_uris, post_logout, backchannel))
}

fn client_json(
    row: &ClientRow,
    redirect_uris: &[String],
    post_logout: &[String],
    backchannel: Option<&str>,
) -> ClientView {
    ClientView {
        id: ClientId::from_uuid(row.id).to_typed_string(),
        client_id: row.client_id.clone(),
        name: row.name.clone(),
        kind: row.kind.clone(),
        token_auth_method: row.token_auth_method.clone(),
        scopes: row.scopes.clone(),
        grant_types: row.grant_types.clone(),
        redirect_uris: redirect_uris.to_vec(),
        post_logout_redirect_uris: post_logout.to_vec(),
        backchannel_logout_uri: backchannel.map(str::to_owned),
        cors_allowed_origins: row.cors_allowed_origins.clone(),
        custom_css: row.custom_css.clone(),
        is_third_party: row.is_third_party,
        created_at: ts(row.created_at),
    }
}

/// Validate a back-channel logout URI — R1-04.
///
/// The empty string means "remove the endpoint", so this returns `Ok(None)` for it rather than an
/// error: an operator clearing a field should not have to send `null` and hope. A fragment is
/// refused because the token is POSTed to this URL — a fragment is never sent to a server, so a URI
/// carrying one would silently deliver nothing.
fn normalise_backchannel_uri(raw: &str) -> Result<Option<String>, ApiError> {
    let uri = raw.trim();
    if uri.is_empty() {
        return Ok(None);
    }
    if !is_absolute_http_url(uri) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "backchannel_logout_uri must be an absolute http(s) URL",
        ));
    }
    if uri.contains('#') {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "backchannel_logout_uri must not carry a fragment: the token is POSTed, and a fragment is never sent to a server",
        ));
    }
    Ok(Some(uri.to_owned()))
}

/// The protocol id rule: lowercase, digits and `-`, 2–32 characters.
fn valid_client_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
        && !value.starts_with('-')
        && !value.ends_with('-')
}

/// Validate and de-duplicate redirect URIs — §6.2.
fn normalise_uris(raw: &[String], field: &str) -> Result<Vec<String>, ApiError> {
    let mut uris: Vec<String> = Vec::new();
    for uri in raw {
        let uri = uri.trim();
        if !is_absolute_http_url(uri) {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("{field} must be absolute http(s) URLs"),
            ));
        }
        if !uris.iter().any(|existing| existing == uri) {
            uris.push(uri.to_owned());
        }
    }
    Ok(uris)
}

/// Validate and de-duplicate CORS origins — §6.2.
fn normalise_origins(raw: &[String]) -> Result<Vec<String>, ApiError> {
    if raw.len() > MAX_CORS_ORIGINS {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("cors_allowed_origins accepts at most {MAX_CORS_ORIGINS} origins"),
        ));
    }
    let mut origins: Vec<String> = Vec::new();
    for raw_origin in raw {
        let Some(origin) = normalise_origin(raw_origin) else {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "cors_allowed_origins must be origins of the form https://app.example.com — no path, query, fragment, userinfo or wildcard",
            ));
        };
        if origin.len() > 255 {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "a CORS origin must be at most 255 characters",
            ));
        }
        if !origins.contains(&origin) {
            origins.push(origin);
        }
    }
    Ok(origins)
}

/// The ceiling on one application's origin list — §6.2 and the schema-38 check.
pub(crate) const MAX_CORS_ORIGINS: usize = 32;

/// Canonicalize one origin to `scheme://host[:port]`, or `None` when it is not an origin.
///
/// The serialization is the one a browser sends: lowercased scheme and host, the default port
/// omitted. A trailing slash is tolerated because that is how people write an origin; anything
/// after it is a path and is refused, so an entry can never admit URLs by prefix.
pub(crate) fn normalise_origin(raw: &str) -> Option<String> {
    let value = raw.trim();
    let (scheme, rest, default_port) = if let Some(rest) = value.strip_prefix("https://") {
        ("https", rest, 443)
    } else if let Some(rest) = value.strip_prefix("http://") {
        ("http", rest, 80)
    } else {
        return None;
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty()
        || authority.contains(['/', '?', '#', '@', '\\'])
        || authority.chars().any(char::is_whitespace)
    {
        return None;
    }
    let bracketed = authority.starts_with('[');
    let (host, port) = if let Some(after) = authority.strip_prefix('[') {
        let (host, tail) = after.split_once(']')?;
        let port = match tail {
            "" => None,
            tail => Some(parse_port(tail.strip_prefix(':')?)?),
        };
        (format!("[{host}]"), port)
    } else if let Some((host, port)) = authority.rsplit_once(':') {
        (host.to_owned(), Some(parse_port(port)?))
    } else {
        (authority.to_owned(), None)
    };
    if host.is_empty() || host == "[]" || !host.is_ascii() || (!bracketed && host.contains(':')) {
        return None;
    }
    let authority = match port.filter(|port| *port != default_port) {
        Some(port) => format!("{}:{port}", host.to_ascii_lowercase()),
        None => host.to_ascii_lowercase(),
    };
    Some(format!("{scheme}://{authority}"))
}

fn parse_port(value: &str) -> Option<u16> {
    if value.is_empty() {
        return None;
    }
    value.parse().ok()
}

/// Validate and de-duplicate the requested scopes against the scope grammar.
pub(crate) fn normalise_scopes(raw: &[String]) -> Result<Vec<String>, ApiError> {
    let mut scopes: Vec<String> = Vec::new();
    for scope in raw {
        let scope = scope.trim();
        if !valid_scope(scope) {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "scopes must match the scope grammar",
            ));
        }
        if !scopes.iter().any(|existing| existing == scope) {
            scopes.push(scope.to_owned());
        }
    }
    Ok(scopes)
}

fn validate_client_grant_types(
    grants: &[String],
    client_id: &str,
    kind: &str,
) -> Result<(), ApiError> {
    if grants.is_empty() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "grant_types must not be empty",
        ));
    }
    for (index, grant) in grants.iter().enumerate() {
        if !matches!(
            GrantType::parse(grant),
            Some(
                GrantType::AuthorizationCode
                    | GrantType::RefreshToken
                    | GrantType::ClientCredentials
                    | GrantType::DeviceCode
                    | GrantType::TokenExchange
                    | GrantType::Ciba
            )
        ) || grants[..index].contains(grant)
        {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "grant_types contains an unsupported or duplicate grant",
            ));
        }
        if kind == "public"
            && matches!(
                grant.as_str(),
                "client_credentials"
                    | "urn:ietf:params:oauth:grant-type:token-exchange"
                    | "urn:openid:params:grant-type:ciba"
            )
        {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "the requested grant requires a confidential client",
            ));
        }
        if client_id == MONACA_ADMIN_CLIENT_ID && grant != "client_credentials" {
            return Err(ApiError::problem(
                kinds::INVALID_REQUEST,
                "monaca-admin only supports client_credentials",
            ));
        }
    }
    Ok(())
}

/// Reserved scopes that grant access to the tenant management API.
pub(crate) fn is_privileged_management_scope(scope: &str) -> bool {
    scope == "monaca:admin" || scope.starts_with("monaca:admin:")
}

fn validate_client_management_scopes(
    access: ManagementAccess,
    client_id: &str,
    kind: &str,
    scopes: &[String],
) -> Result<(), ApiError> {
    if scopes
        .iter()
        .any(|scope| is_privileged_management_scope(scope))
        && (access < ManagementAccess::Full
            || client_id != MONACA_ADMIN_CLIENT_ID
            || kind != "confidential")
    {
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            "only the full administrator may assign management scopes to the confidential monaca-admin client",
        ));
    }
    Ok(())
}

/// A fresh 256-bit secret, returned to the administrator exactly once.
fn generate_client_secret() -> String {
    encode_base64url(&generate_challenge())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_ids_are_lowercase_slugs() {
        assert!(valid_client_id("my-app"));
        assert!(valid_client_id("app1"));
        assert!(!valid_client_id("My-App"));
        assert!(!valid_client_id("-app"));
        assert!(!valid_client_id("app-"));
        assert!(!valid_client_id("a"));
        assert!(!valid_client_id("app_1"));
    }

    #[test]
    fn redirect_uris_must_be_absolute_and_are_deduplicated() {
        let uris = normalise_uris(
            &[
                " https://app.example/callback ".into(),
                "https://app.example/callback".into(),
                "http://localhost:5173/cb".into(),
            ],
            "redirect_uris",
        )
        .expect("valid");
        assert_eq!(
            uris,
            vec![
                "https://app.example/callback".to_string(),
                "http://localhost:5173/cb".to_string()
            ]
        );
        assert!(normalise_uris(&["/callback".into()], "redirect_uris").is_err());
    }

    #[test]
    fn scopes_are_validated_and_deduplicated() {
        let scopes = normalise_scopes(&["openid".into(), "openid".into(), "tools:read".into()])
            .expect("valid");
        assert_eq!(scopes, vec!["openid".to_string(), "tools:read".to_string()]);
        assert!(normalise_scopes(&["bad scope".into()]).is_err());
    }

    #[test]
    fn management_scopes_are_identified_as_privileged() {
        assert!(is_privileged_management_scope("monaca:admin"));
        assert!(is_privileged_management_scope("monaca:admin:clients"));
        assert!(!is_privileged_management_scope("monaca:administrator"));
        assert!(!is_privileged_management_scope("tools:read"));
    }

    #[test]
    fn only_full_access_can_assign_management_scope_to_the_confidential_admin_client() {
        let scopes = vec!["monaca:admin".to_owned()];
        assert!(
            validate_client_management_scopes(
                ManagementAccess::Write,
                MONACA_ADMIN_CLIENT_ID,
                "confidential",
                &scopes,
            )
            .is_err()
        );
        assert!(
            validate_client_management_scopes(
                ManagementAccess::Full,
                "another-client",
                "confidential",
                &scopes,
            )
            .is_err()
        );
        assert!(
            validate_client_management_scopes(
                ManagementAccess::Full,
                MONACA_ADMIN_CLIENT_ID,
                "public",
                &scopes,
            )
            .is_err()
        );
        assert!(
            validate_client_management_scopes(
                ManagementAccess::Full,
                MONACA_ADMIN_CLIENT_ID,
                "confidential",
                &scopes,
            )
            .is_ok()
        );
    }

    #[test]
    fn cors_origins_are_canonicalized_and_deduplicated() {
        let origins = normalise_origins(&[
            " https://App.Example.com:443/ ".into(),
            "https://app.example.com".into(),
            "http://localhost:5173".into(),
            "http://localhost:80".into(),
            "http://[::1]:5174".into(),
        ])
        .expect("valid");
        assert_eq!(
            origins,
            vec![
                "https://app.example.com".to_string(),
                "http://localhost:5173".to_string(),
                "http://localhost".to_string(),
                "http://[::1]:5174".to_string(),
            ]
        );
    }

    #[test]
    fn cors_origins_refuse_paths_wildcards_and_junk() {
        for bad in [
            "*",
            "https://app.example.com/callback",
            "https://app.example.com?x=1",
            "https://app.example.com#frag",
            "https://user@app.example.com",
            "ftp://app.example.com",
            "https://",
            "https://app.example.com:99999",
            "https://app.example.com:port",
            "http://[::1",
            "https://::1",
            "https://app example.com",
        ] {
            assert!(normalise_origins(&[bad.into()]).is_err(), "accepted {bad}");
        }
        assert!(
            normalise_origins(&vec!["https://a.example".into(); MAX_CORS_ORIGINS + 1]).is_err()
        );
    }
}
