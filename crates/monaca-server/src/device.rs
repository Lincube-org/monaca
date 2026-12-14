//! RFC 8628 device authorization grant — batch O.
//!
//! The device gets a device code and a short user code; a signed-in browser approves the user
//! code, and the device polls the token endpoint. The state machine lives in
//! `Store::poll_device_authorization` so `slow_down` and single-use redemption are atomic.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Form, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_crypto::{generate_challenge, hash_secret};
use serde::Deserialize;
use serde_json::json;
use time::Duration;
use uuid::Uuid;

use crate::account::signed_in_account;
use crate::client_ip::ClientIp;
use crate::error::{ApiError, kinds};
use crate::protocol::{authenticate_client, basic_auth};
use crate::session;
use crate::state::AppState;

const DEVICE_CODE_TTL_SECS: i64 = 600;
const DEVICE_POLL_INTERVAL_SECS: i32 = 5;
const USER_CODE_LEN: usize = 8;
const USER_CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/// The form body of `POST /t/{tenant}/oauth2/device_authorization`.
#[derive(Debug, Deserialize)]
pub struct DeviceAuthorizationForm {
    /// The protocol client id, when not supplied through HTTP Basic.
    pub client_id: Option<String>,
    /// `client_secret_post` secret, when not supplied through HTTP Basic.
    pub client_secret: Option<String>,
    /// Space-delimited scopes; absent means the client's full scope set.
    pub scope: Option<String>,
}

/// `POST /t/{tenant}/oauth2/device_authorization` — RFC 8628 §3.1.
pub async fn device_authorization(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    client_ip: ClientIp,
    Form(form): Form<DeviceAuthorizationForm>,
) -> Result<Response, ApiError> {
    state
        .enforce_ip_rate_limit(client_ip.0, "device_authorization")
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
        .any(|grant| grant == monaca_oidc::GrantType::DeviceCode.as_str())
    {
        return Err(ApiError::token(
            monaca_oidc::TokenErrorCode::UnauthorizedClient,
            "this client is not registered for the device authorization grant",
        ));
    }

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

    let device_code = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let user_code = generate_user_code();
    let now = state.now();
    state
        .store
        .insert_device_authorization(
            &tenant,
            &hash_secret(&device_code),
            &user_code,
            client.id,
            &requested,
            DEVICE_POLL_INTERVAL_SECS,
            now + Duration::seconds(DEVICE_CODE_TTL_SECS),
        )
        .await?;

    let verification_uri = format!("{}/device", state.config.public_base_url);
    Ok(Json(json!({
        "device_code": device_code,
        "user_code": user_code,
        "verification_uri": verification_uri,
        "verification_uri_complete": format!("{verification_uri}?user_code={user_code}"),
        "expires_in": DEVICE_CODE_TTL_SECS,
        "interval": DEVICE_POLL_INTERVAL_SECS,
    }))
    .into_response())
}

/// The JSON body of the approval endpoint; `decision` and `approve` are both accepted because
/// browser and test clients shaped the same action differently.
#[derive(Debug, Deserialize)]
pub struct DeviceVerifyBody {
    /// The short code displayed by the device.
    pub user_code: Option<String>,
    /// `allow` or `deny`.
    pub decision: Option<String>,
    /// Boolean form of the same decision.
    pub approve: Option<bool>,
}

/// `POST /t/{tenant}/device/verify` and its `/oauth2/device/verify` alias.
pub async fn device_verify(
    State(state): State<Arc<AppState>>,
    Path(tenant_slug): Path<String>,
    headers: HeaderMap,
    Json(body): Json<DeviceVerifyBody>,
) -> Result<Response, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant_slug, &headers).await?;
    let user_code = body
        .user_code
        .as_deref()
        .map(str::trim)
        .filter(|code| !code.is_empty())
        .ok_or_else(|| ApiError::problem(kinds::INVALID_REQUEST, "user_code is required"))?
        .to_uppercase();
    let allow = match body.decision.as_deref() {
        Some("allow") => true,
        Some("deny") => false,
        _ => body.approve.unwrap_or(false),
    };
    let org: monaca_store::OrgRow = state
        .store
        .org_by_slug(&tenant, &state.config.default_org)
        .await?;
    let session_id = session::session_id(&headers);
    let row = if allow {
        state
            .store
            .approve_device_authorization(
                &tenant,
                &user_code,
                account.id,
                org.id,
                session_id,
                state.now(),
            )
            .await?
    } else {
        state
            .store
            .deny_device_authorization(&tenant, &user_code, state.now())
            .await?
    };
    if row.is_none() {
        return Err(ApiError::problem(
            kinds::NOT_FOUND,
            "unknown or expired user_code",
        ));
    }
    Ok((
        StatusCode::OK,
        Json(json!({ "status": if allow { "approved" } else { "denied" } })),
    )
        .into_response())
}

fn generate_user_code() -> String {
    let bytes = generate_challenge();
    bytes
        .iter()
        .take(USER_CODE_LEN)
        .map(|byte| USER_CODE_ALPHABET[(*byte & 31) as usize] as char)
        .collect()
}
