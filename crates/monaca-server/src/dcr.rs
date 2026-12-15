//! Dynamic Client Registration (RFC 7591) — `POST /t/{tenant}/oauth2/register`.
//!
//! This is the developer-facing registration surface. It creates the same `tenant.clients` row
//! as `POST /v1/clients`, but accepts RFC 7591 metadata and returns the client secret exactly
//! once. The first iteration is deliberately anonymous in dev/CI; the Initial Access Token policy
//! and client quotas land with the rest of the Batch O hardening.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::{encode_base64url, generate_challenge, hash_password};
use monaca_oidc::is_absolute_http_url;
use monaca_types::{ClientId, EventId, TypedId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::client_ip::ClientIp;
use crate::state::AppState;

/// The largest number of redirect URIs one registration may carry.
const MAX_REDIRECT_URIS: usize = 32;
/// The largest number of post-logout redirect URIs one registration may carry.
const MAX_POST_LOGOUT_URIS: usize = 32;

/// The body of `POST /t/{tenant}/oauth2/register`.
#[derive(Debug, Default, Deserialize, utoipa::ToSchema)]
pub struct RegisterRequest {
    /// Where authorization codes may be sent.
    pub redirect_uris: Option<Vec<String>>,
    /// RP-initiated-logout targets.
    pub post_logout_redirect_uris: Option<Vec<String>>,
    /// `authorization_code`, `refresh_token` and/or `client_credentials`.
    pub grant_types: Option<Vec<String>>,
    /// Only `code` is supported.
    pub response_types: Option<Vec<String>>,
    /// `none`, `client_secret_basic` or `client_secret_post`.
    pub token_endpoint_auth_method: Option<String>,
    /// Human-readable application name.
    pub client_name: Option<String>,
    /// Space-delimited scopes the application may ask for.
    pub scope: Option<String>,
    /// `web` or `native`; accepted for RFC 7591 compatibility.
    pub application_type: Option<String>,
    /// Reserved for `private_key_jwt`; not supported through DCR yet.
    #[schema(value_type = Option<Object>)]
    pub jwks: Option<Value>,
    /// Reserved for `private_key_jwt`; not supported through DCR yet.
    pub jwks_uri: Option<String>,
}

/// The RFC 7591 response body.
#[derive(Debug, Serialize)]
pub struct RegisterResponse {
    /// The protocol `client_id` generated for this registration.
    pub client_id: String,
    /// The secret, returned exactly once for confidential clients.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Unix timestamp of registration.
    pub client_id_issued_at: i64,
    /// `0` means the secret does not expire.
    pub client_secret_expires_at: i64,
    /// Display name.
    pub client_name: String,
    /// Registered redirect URIs.
    pub redirect_uris: Vec<String>,
    /// Registered post-logout redirect URIs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub post_logout_redirect_uris: Vec<String>,
    /// Granted grant types.
    pub grant_types: Vec<String>,
    /// Granted response types.
    pub response_types: Vec<String>,
    /// Token endpoint authentication method.
    pub token_endpoint_auth_method: String,
    /// Granted scopes as a space-delimited string.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// The management API's row id, so a test or operator can delete the client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// The validation outcome, before the asynchronous secret hashing step.
struct ValidatedRegistration {
    client_id: String,
    name: String,
    kind: &'static str,
    token_auth_method: &'static str,
    scopes: Vec<String>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
}

/// An RFC 7591 error response; unlike the RFC 9457 problem document the management API uses.
#[derive(Debug)]
pub struct DcrError {
    status: StatusCode,
    error: &'static str,
    description: String,
}

impl DcrError {
    fn invalid_redirect_uri(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_redirect_uri",
            description: description.into(),
        }
    }

    fn invalid_client_metadata(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            error: "invalid_client_metadata",
            description: description.into(),
        }
    }

    fn invalid_client(description: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            error: "invalid_client",
            description: description.into(),
        }
    }

    fn not_found() -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            error: "invalid_request",
            description: "tenant is not available".into(),
        }
    }

    fn rate_limited(retry_after: u64) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            error: "temporarily_unavailable",
            description: format!("retry after {retry_after} seconds"),
        }
    }

    fn quota_exceeded() -> Self {
        Self {
            status: StatusCode::FORBIDDEN,
            error: "quota_exceeded",
            description: "the tenant's client quota is exhausted".into(),
        }
    }

    fn server_error() -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            error: "server_error",
            description: "the registration could not be stored".into(),
        }
    }
}

impl IntoResponse for DcrError {
    fn into_response(self) -> Response {
        (
            self.status,
            Json(json!({
                "error": self.error,
                "error_description": self.description,
            })),
        )
            .into_response()
    }
}

/// `POST /t/{tenant}/oauth2/register` — RFC 7591 dynamic client registration.
#[utoipa::path(
    post,
    path = "/t/{tenant}/oauth2/register",
    tag = "protocol",
    summary = "Dynamic client registration",
    responses(
        (status = 201, description = "The registered client and its one-time secret."),
        (status = 400, description = "Invalid redirect URI or client metadata."),
        (status = 401, description = "Initial Access Token required or invalid.")
    )
)]
pub async fn register(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    client_ip: ClientIp,
    Json(body): Json<RegisterRequest>,
) -> Result<Response, DcrError> {
    state
        .enforce_ip_rate_limit(client_ip.0, "register")
        .await
        .map_err(|_| DcrError::rate_limited(60))?;
    let tenant = state
        .tenant(&tenant_slug)
        .await
        .map_err(|_| DcrError::not_found())?;
    // Production registration is controlled: an Initial Access Token is a normal management
    // token for the same tenant. Tenants can also require it in dev through the sign-in
    // experience page; the open path is what the acceptance suite exercises by default.
    let policy = state
        .store
        .dcr_policy(&tenant)
        .await
        .map_err(|_| DcrError::server_error())?;
    if state.config.production || policy.require_initial_access_token {
        let (admin_tenant, _) = crate::management::authorize_admin_family(
            &state,
            &headers,
            crate::management::ManagementAccess::Read,
            crate::management::ManagementFamily::Clients,
        )
        .await
        .map_err(|_| {
            DcrError::invalid_client("production registration requires an initial access token")
        })?;
        if admin_tenant.id != tenant.id {
            return Err(DcrError::invalid_client(
                "the initial access token belongs to another tenant",
            ));
        }
    }

    let validated = validate(&body)?;
    let (secret, secret_phc) = match validated.token_auth_method {
        "none" => (None, None),
        _ => {
            let secret = encode_base64url(&generate_challenge());
            let phc = hash_password(secret.clone(), state.argon)
                .await
                .map_err(|_| DcrError::server_error())?;
            (Some(secret), Some(phc))
        }
    };

    let row = state
        .store
        .insert_client(
            &tenant,
            &validated.client_id,
            &validated.name,
            validated.kind,
            secret_phc.as_deref(),
            validated.token_auth_method,
            &validated.scopes,
            &validated.grant_types,
            &validated.redirect_uris,
            &validated.post_logout_redirect_uris,
            &[],
            // Dynamic registration is initiated by an untrusted party. The resulting client must
            // show the user consent before it can receive an authorization code, even when the
            // metadata omits an explicit first-party declaration.
            true,
            // A dynamically registered client gets no hosted-page CSS. RFC 7591 registration is
            // open to anyone the tenant's policy admits, and the CSS appears on the *tenant's*
            // sign-in page — letting an anonymous registrant restyle it is an attack on every user
            // of the tenant, not a preference of the registrant. An administrator sets it later
            // with PATCH /v1/clients/{client}.
            None,
        )
        .await
        .map_err(|err| match err {
            monaca_store::StoreError::QuotaExceeded => DcrError::quota_exceeded(),
            other => {
                tracing::warn!(%other, "DCR could not insert the client");
                DcrError::server_error()
            }
        })?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "client.created".into(),
        actor_chain: vec![AuditActor {
            actor_type: AuditActorType::Tenant,
            id: tenant.tenant_id().to_typed_string(),
        }],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "client_id": row.client_id,
            "name": row.name,
            "kind": row.kind,
            "dcr": true,
        }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append DCR client.created audit event");
    }

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            client_id: row.client_id,
            client_secret: secret,
            client_id_issued_at: state.now().unix_timestamp(),
            client_secret_expires_at: 0,
            client_name: row.name,
            redirect_uris: validated.redirect_uris,
            post_logout_redirect_uris: validated.post_logout_redirect_uris,
            grant_types: validated.grant_types,
            response_types: validated.response_types,
            token_endpoint_auth_method: row.token_auth_method,
            scope: validated.scopes.join(" "),
            id: Some(ClientId::from_uuid(row.id).to_typed_string()),
        }),
    )
        .into_response())
}

fn validate(body: &RegisterRequest) -> Result<ValidatedRegistration, DcrError> {
    if body.jwks.is_some() || body.jwks_uri.is_some() {
        return Err(DcrError::invalid_client_metadata(
            "jwks and jwks_uri are not accepted through DCR yet; use a management-created client",
        ));
    }
    if let Some(application_type) = body.application_type.as_deref()
        && !matches!(application_type, "web" | "native")
    {
        return Err(DcrError::invalid_client_metadata(
            "application_type must be `web` or `native`",
        ));
    }

    let grant_types = match body.grant_types.clone() {
        Some(values) if !values.is_empty() => values,
        Some(_) => {
            return Err(DcrError::invalid_client_metadata(
                "grant_types must not be empty",
            ));
        }
        None => vec!["authorization_code".to_owned()],
    };
    for grant in &grant_types {
        if !matches!(
            grant.as_str(),
            "authorization_code" | "refresh_token" | "client_credentials"
        ) {
            return Err(DcrError::invalid_client_metadata(format!(
                "grant_type `{grant}` is not supported"
            )));
        }
    }
    let response_types = body
        .response_types
        .clone()
        .unwrap_or_else(|| vec!["code".to_owned()]);
    for response in &response_types {
        if response != "code" {
            return Err(DcrError::invalid_client_metadata(format!(
                "response_type `{response}` is not supported"
            )));
        }
    }
    if grant_types
        .iter()
        .any(|grant| grant == "authorization_code")
        && !response_types.iter().any(|response| response == "code")
    {
        return Err(DcrError::invalid_client_metadata(
            "authorization_code requires response_type `code`",
        ));
    }

    let requested_method = body
        .token_endpoint_auth_method
        .as_deref()
        .unwrap_or("client_secret_basic");
    let (kind, token_auth_method): (&'static str, &'static str) = match requested_method {
        "none" => ("public", "none"),
        "client_secret_basic" => ("confidential", "client_secret_basic"),
        "client_secret_post" => ("confidential", "client_secret_post"),
        "private_key_jwt" => {
            return Err(DcrError::invalid_client_metadata(
                "private_key_jwt registration is not available through DCR yet",
            ));
        }
        other => {
            return Err(DcrError::invalid_client_metadata(format!(
                "token_endpoint_auth_method `{other}` is not supported"
            )));
        }
    };
    if token_auth_method == "none"
        && grant_types
            .iter()
            .any(|grant| grant == "client_credentials")
    {
        return Err(DcrError::invalid_client_metadata(
            "a public client cannot use client_credentials",
        ));
    }

    let redirect_uris = normalise_redirect_uris(
        body.redirect_uris.as_deref().unwrap_or_default(),
        "redirect_uris",
        MAX_REDIRECT_URIS,
    )?;
    if grant_types
        .iter()
        .any(|grant| grant == "authorization_code")
        && redirect_uris.is_empty()
    {
        return Err(DcrError::invalid_client_metadata(
            "redirect_uris is required for authorization_code",
        ));
    }
    let post_logout_redirect_uris = normalise_redirect_uris(
        body.post_logout_redirect_uris
            .as_deref()
            .unwrap_or_default(),
        "post_logout_redirect_uris",
        MAX_POST_LOGOUT_URIS,
    )?;

    let scopes: Vec<String> = body
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    if scopes
        .iter()
        .any(|scope| crate::clients::is_privileged_management_scope(scope))
    {
        return Err(DcrError::invalid_client_metadata(
            "monaca:admin cannot be granted through self-service registration",
        ));
    }
    let scopes = crate::clients::normalise_scopes(&scopes)
        .map_err(|_| DcrError::invalid_client_metadata("scope contains an invalid value"))?;

    let name = body
        .client_name
        .as_deref()
        .unwrap_or("Untitled application")
        .trim();
    if name.is_empty() || name.len() > 80 {
        return Err(DcrError::invalid_client_metadata(
            "client_name must be 1-80 characters",
        ));
    }

    Ok(ValidatedRegistration {
        client_id: Uuid::now_v7().simple().to_string(),
        name: name.to_owned(),
        kind,
        token_auth_method,
        scopes,
        redirect_uris,
        post_logout_redirect_uris,
        grant_types,
        response_types,
    })
}

fn normalise_redirect_uris(
    raw: &[String],
    field: &str,
    max: usize,
) -> Result<Vec<String>, DcrError> {
    if raw.len() > max {
        return Err(DcrError::invalid_redirect_uri(format!(
            "{field} accepts at most {max} URIs"
        )));
    }
    let mut uris: Vec<String> = Vec::new();
    for uri in raw {
        let uri = uri.trim();
        if !dcr_redirect_uri_allowed(uri) {
            return Err(DcrError::invalid_redirect_uri(format!(
                "{field} must be absolute HTTPS URLs (HTTP is allowed only for loopback)"
            )));
        }
        if !uris.iter().any(|existing| existing == uri) {
            uris.push(uri.to_owned());
        }
    }
    Ok(uris)
}

/// RFC 7591 §2: redirect URIs must be absolute and must not contain a fragment. HTTP is
/// tolerated only for loopback development; everything else must be HTTPS.
fn dcr_redirect_uri_allowed(uri: &str) -> bool {
    if !is_absolute_http_url(uri) || uri.contains('*') || uri.contains('#') {
        return false;
    }
    if uri.starts_with("https://") {
        return true;
    }
    let Some(rest) = uri.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?']).next().unwrap_or_default();
    let host = authority
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(authority);
    matches!(host, "localhost" | "127.0.0.1" | "[::1]")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_body() -> RegisterRequest {
        RegisterRequest {
            redirect_uris: Some(vec!["https://app.example.test/cb".into()]),
            grant_types: Some(vec!["authorization_code".into(), "refresh_token".into()]),
            response_types: Some(vec!["code".into()]),
            client_name: Some("Example".into()),
            scope: Some("openid profile email offline_access".into()),
            ..RegisterRequest::default()
        }
    }

    #[test]
    fn defaults_are_a_confidential_authorization_code_client() {
        let validated = validate(&valid_body()).expect("valid");
        assert_eq!(validated.kind, "confidential");
        assert_eq!(validated.token_auth_method, "client_secret_basic");
        assert_eq!(
            validated.grant_types,
            ["authorization_code", "refresh_token"]
        );
        assert_eq!(validated.response_types, ["code"]);
        assert_eq!(validated.redirect_uris, ["https://app.example.test/cb"]);
        assert_eq!(validated.scopes.len(), 4);
    }

    #[test]
    fn redirect_uris_reject_relative_wildcard_fragment_and_javascript() {
        for bad in [
            "/relative/callback",
            "https://*.example.test/callback",
            "https://app.example.test/cb#fragment",
            "javascript:alert(1)",
            "http://example.test/cb",
        ] {
            let mut body = valid_body();
            body.redirect_uris = Some(vec![bad.into()]);
            assert!(validate(&body).is_err(), "accepted {bad}");
        }
    }

    #[test]
    fn loopback_http_redirect_is_allowed() {
        let mut body = valid_body();
        body.redirect_uris = Some(vec!["http://127.0.0.1:48730/auth/callback".into()]);
        assert!(validate(&body).is_ok());
    }

    #[test]
    fn authorization_code_requires_redirect_uris() {
        let mut body = valid_body();
        body.redirect_uris = Some(vec![]);
        assert!(validate(&body).is_err());
    }

    #[test]
    fn implicit_and_public_client_credentials_are_rejected() {
        let mut implicit = valid_body();
        implicit.grant_types = Some(vec!["implicit".into()]);
        implicit.response_types = Some(vec!["token".into()]);
        assert!(validate(&implicit).is_err());

        let mut public_m2m = valid_body();
        public_m2m.grant_types = Some(vec!["client_credentials".into()]);
        public_m2m.response_types = Some(vec![]);
        public_m2m.token_endpoint_auth_method = Some("none".into());
        assert!(validate(&public_m2m).is_err());
    }

    #[test]
    fn privileged_scope_is_refused() {
        for scope in ["openid monaca:admin", "openid monaca:admin:clients"] {
            let mut body = valid_body();
            body.scope = Some(scope.into());
            assert!(validate(&body).is_err());
        }
    }
}
