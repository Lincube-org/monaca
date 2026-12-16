//! The MCP Token Vault's browser flow — R3.
//!
//! This remains server-owned until the independently runnable MCP worker owns upstream OAuth;
//! public routing must never expose a partial or unauthenticated replacement.
//!
//! An upstream MCP server that speaks OAuth needs a credential per person: the point of a
//! model-context host is that the tool sees *whose* agent is calling. This module is the
//! authorization-code half of that:
//!
//! 1. `…/authorize` resolves the signed-in account from its SSO cookie, generates a PKCE verifier,
//!    seals it under a random `state` nonce and redirects the browser upstream.
//! 2. `…/callback` consumes that state (single use), exchanges the code at the provider's token
//!    endpoint and stores the sealed tokens for `(server, account)`.
//! 3. `…/disconnect` forgets them.
//!
//! Nothing here is reachable for a server whose `upstream_auth` is not `oauth`: those answer `404`,
//! because a route that cannot work is not a capability.

use std::collections::HashMap;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use monaca_store::{McpServerRow, McpUpstreamTokenWrite, TenantRow};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::Duration;

use crate::error::{ApiError, kinds};
use crate::state::AppState;

/// How long a pending connect stays usable. Long enough to sign in at the provider, short enough
/// that an abandoned tab cannot be replayed tomorrow.
const STATE_TTL: Duration = Duration::seconds(600);

/// The callback query a provider appends to the redirect.
#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    /// The authorization code.
    pub code: Option<String>,
    /// The `state` nonce this server issued.
    pub state: Option<String>,
    /// A provider-side refusal.
    pub error: Option<String>,
}

/// Resolve `{server}` and require that it authenticates upstream with OAuth.
async fn oauth_server(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    name: &str,
) -> Result<McpServerRow, ApiError> {
    let row = state
        .store
        .mcp_server_by_name(tenant, name)
        .await?
        .ok_or_else(|| ApiError::not_found("mcp server"))?;
    if row.upstream_auth != "oauth" {
        return Err(ApiError::not_found("mcp oauth connection"));
    }
    if !row.enabled {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server is disabled",
        ));
    }
    Ok(row)
}

/// The redirect URI the provider must call back: this server's own callback route.
fn redirect_uri(state: &AppState, tenant: &TenantRow, server: &str) -> String {
    format!(
        "{}/t/{}/account/mcp/{}/callback",
        state.config.public_base_url.trim_end_matches('/'),
        tenant.slug,
        server
    )
}

/// `GET /t/{tenant}/account/mcp/{server}/authorize` — start the upstream connect.
pub async fn mcp_authorize(
    State(state): State<Arc<AppState>>,
    Path((slug, server)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (tenant, account) = crate::account::signed_in_account(&state, &slug, &headers).await?;
    let row = oauth_server(&state, &tenant, &server).await?;
    let Some(authorization_endpoint) = row.oauth_authorization_endpoint.as_deref() else {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server has no authorization endpoint",
        ));
    };
    let Some(client_id) = row.oauth_client_id.as_deref() else {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server has no OAuth client id",
        ));
    };
    let authorization = crate::outbound::guard(
        authorization_endpoint,
        443,
        state.config.allow_private_outbound,
        state.config.production,
    )
    .await
    .map_err(|_| {
        ApiError::problem(
            kinds::INVALID_REQUEST,
            "the OAuth authorization endpoint was refused",
        )
    })?;

    let verifier = hex::encode(monaca_crypto::generate_challenge());
    let challenge = pkce_challenge(&verifier);
    let nonce = hex::encode(monaca_crypto::generate_challenge());
    let sealed_verifier = monaca_crypto::seal(&state.tenant_dek(&tenant)?, verifier.as_bytes())
        .map_err(ApiError::internal)?;
    state
        .store
        .mcp_oauth_state_put(
            &tenant,
            row.id,
            account.account_id(),
            &nonce,
            &sealed_verifier,
            state.now() + STATE_TTL,
        )
        .await?;

    let mut url = format!("{}?response_type=code", authorization.url);
    url.push_str(&format!("&client_id={}", urlencode(client_id)));
    url.push_str(&format!(
        "&redirect_uri={}",
        urlencode(&redirect_uri(&state, &tenant, &row.name))
    ));
    if !row.oauth_scopes.is_empty() {
        url.push_str(&format!(
            "&scope={}",
            urlencode(&row.oauth_scopes.join(" "))
        ));
    }
    url.push_str(&format!("&state={}", urlencode(&nonce)));
    url.push_str("&code_challenge_method=S256");
    url.push_str(&format!("&code_challenge={}", urlencode(&challenge)));
    Ok(Redirect::temporary(&url).into_response())
}

/// `GET /t/{tenant}/account/mcp/{server}/callback` — finish the exchange and store the tokens.
pub async fn mcp_callback(
    State(state): State<Arc<AppState>>,
    Path((slug, server)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Result<Response, ApiError> {
    let (tenant, account) = crate::account::signed_in_account(&state, &slug, &headers).await?;
    let row = oauth_server(&state, &tenant, &server).await?;
    if let Some(error) = query.error.as_deref() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("the provider refused the connection: {error}"),
        ));
    }
    let (Some(code), Some(nonce)) = (query.code.as_deref(), query.state.as_deref()) else {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the callback needs `code` and `state`",
        ));
    };
    let Some(pending) = state
        .store
        .mcp_oauth_state_take(&tenant, row.id, nonce)
        .await?
    else {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the connection request is unknown, expired or already used",
        ));
    };
    // The state belongs to the browser that started it: a leaked callback URL must not attach an
    // upstream account to somebody else's session.
    if pending.account_id != account.account_id().uuid() {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "this connection belongs to another account",
        ));
    }
    let verifier = String::from_utf8(state.open_tenant(&tenant, &pending.code_verifier_enc)?)
        .map_err(|err| ApiError::internal(format!("pkce verifier: {err}")))?;

    let Some(token_endpoint) = row.oauth_token_endpoint.as_deref() else {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server has no token endpoint",
        ));
    };
    let client_id = row.oauth_client_id.clone().unwrap_or_default();
    let client_secret = match row.oauth_client_secret_enc.as_deref() {
        Some(sealed) => String::from_utf8(state.open_tenant(&tenant, sealed)?)
            .map_err(|err| ApiError::internal(format!("client secret: {err}")))?,
        None => String::new(),
    };
    let callback = redirect_uri(&state, &tenant, &row.name);
    let mut form: HashMap<&str, &str> = HashMap::new();
    form.insert("grant_type", "authorization_code");
    form.insert("code", code);
    form.insert("redirect_uri", callback.as_str());
    form.insert("code_verifier", verifier.as_str());
    let granted = exchange_code(
        &state,
        &tenant,
        token_endpoint,
        &client_id,
        &client_secret,
        &form,
    )
    .await?;

    state
        .store
        .upsert_mcp_upstream_token(&tenant, row.id, account.account_id(), None, &granted)
        .await?;

    // A browser wants the console back; a test or a CLI asks for JSON and gets the same facts
    // without a redirect to follow. The token itself is never echoed.
    if accepts_json(&headers) {
        return Ok(Json(McpTokenView {
            server: row.name.clone(),
            connected: true,
            scopes: granted.scopes.clone(),
            expires_at: granted.expires_at.map(|at| at.to_string()),
        })
        .into_response());
    }

    Ok(Redirect::temporary(&format!(
        "{}/mcp-servers?connected={}",
        state.config.console_url.trim_end_matches('/'),
        urlencode(&row.name)
    ))
    .into_response())
}

/// The Token Vault's non-redirect reply. The shape is documented as `McpTokenView`.
#[derive(Debug, Serialize)]
pub struct McpTokenView {
    pub server: String,
    pub connected: bool,
    pub scopes: Vec<String>,
    pub expires_at: Option<String>,
}

fn accepts_json(headers: &HeaderMap) -> bool {
    headers
        .get(axum::http::header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("application/json"))
}

/// `POST /t/{tenant}/account/mcp/{server}/disconnect` — forget the upstream credential.
pub async fn mcp_disconnect(
    State(state): State<Arc<AppState>>,
    Path((slug, server)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let (tenant, account) = crate::account::signed_in_account(&state, &slug, &headers).await?;
    let row = oauth_server(&state, &tenant, &server).await?;
    if !state
        .store
        .delete_mcp_upstream_token(&tenant, row.id, account.account_id(), None)
        .await?
    {
        return Err(ApiError::not_found("mcp connection"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// The PKCE S256 challenge: base64url(SHA-256(verifier)) without padding.
fn pkce_challenge(verifier: &str) -> String {
    let digest = hex::decode(monaca_crypto::sha256_hex(verifier.as_bytes()))
        .expect("sha256_hex always yields 64 hex characters");
    data_encoding::BASE64URL_NOPAD.encode(&digest)
}

/// Percent-encode one query component. Small and total rather than pulling a URL builder: every
/// value here is internal (`client_id`, scopes, own redirect URI, hex nonces).
fn urlencode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// Exchange a code at the provider, trying `client_secret_basic` then `client_secret_post`.
///
/// Providers are not uniform here, and the fallback is scoped to a `401`: a `400` means the request
/// itself is wrong, and retrying it in another shape would only hide that.
async fn exchange_code(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    token_endpoint: &str,
    client_id: &str,
    client_secret: &str,
    form: &HashMap<&str, &str>,
) -> Result<McpUpstreamTokenWrite, ApiError> {
    let endpoint = post_form(
        state,
        token_endpoint,
        &basic_credentials(client_id, client_secret),
        form,
    )
    .await?;
    let body = match endpoint {
        PostOutcome::Body(body) => body,
        PostOutcome::Unauthorised => {
            // The provider wants the credentials in the body. The same form plus two fields.
            let mut params: HashMap<&str, &str> = form.clone();
            params.insert("client_id", client_id);
            params.insert("client_secret", client_secret);
            match post_form(state, token_endpoint, "", &params).await? {
                PostOutcome::Body(body) => body,
                PostOutcome::Unauthorised => {
                    return Err(ApiError::problem(
                        kinds::UNAVAILABLE,
                        "the token endpoint rejected the client credentials",
                    ));
                }
            }
        }
    };

    let Some(access_token) = body.get("access_token").and_then(Value::as_str) else {
        return Err(ApiError::problem(
            kinds::UNAVAILABLE,
            "the token endpoint returned no access token",
        ));
    };
    let dek = state.tenant_dek(tenant)?;
    let access_token_enc = monaca_crypto::seal(&dek, access_token.as_bytes())
        .map_err(|err| ApiError::internal(format!("sealing the access token: {err}")))?;
    let refresh_token_enc = match body.get("refresh_token").and_then(Value::as_str) {
        Some(refresh) => Some(
            monaca_crypto::seal(&dek, refresh.as_bytes())
                .map_err(|err| ApiError::internal(format!("sealing the refresh token: {err}")))?,
        ),
        None => None,
    };
    let expires_at = body
        .get("expires_in")
        .and_then(Value::as_i64)
        .filter(|seconds| *seconds > 0)
        .map(|seconds| state.now() + Duration::seconds(seconds));
    let scopes = body
        .get("scope")
        .and_then(Value::as_str)
        .map(|scope| {
            scope
                .split_ascii_whitespace()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(McpUpstreamTokenWrite {
        access_token_enc,
        refresh_token_enc,
        expires_at,
        scopes,
    })
}

/// Ask the provider for a new access token from a stored refresh token.
///
/// The same two-shape exchange the callback performs, so a provider that only accepts
/// `client_secret_post` refreshes exactly as it connected.
pub(crate) async fn refresh_upstream(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    row: &McpServerRow,
    refresh_token: &str,
) -> Result<McpUpstreamTokenWrite, ApiError> {
    let Some(token_endpoint) = row.oauth_token_endpoint.as_deref() else {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server has no token endpoint",
        ));
    };
    let client_id = row.oauth_client_id.clone().unwrap_or_default();
    let client_secret = match row.oauth_client_secret_enc.as_deref() {
        Some(sealed) => String::from_utf8(state.open_tenant(tenant, sealed)?)
            .map_err(|err| ApiError::internal(format!("client secret: {err}")))?,
        None => String::new(),
    };
    let mut form: HashMap<&str, &str> = HashMap::new();
    form.insert("grant_type", "refresh_token");
    form.insert("refresh_token", refresh_token);
    exchange_code(
        state,
        tenant,
        token_endpoint,
        &client_id,
        &client_secret,
        &form,
    )
    .await
}

/// The `Basic` header value for a client id and secret.
fn basic_credentials(client_id: &str, client_secret: &str) -> String {
    let raw = format!("{client_id}:{client_secret}");
    format!("Basic {}", data_encoding::BASE64.encode(raw.as_bytes()))
}

/// What a token request produced.
enum PostOutcome {
    /// A parsed JSON body.
    Body(Value),
    /// `401` — the client credentials were not accepted in the shape that was sent.
    Unauthorised,
}

/// One form POST to a token endpoint over the screened, pinned client.
async fn post_form(
    state: &Arc<AppState>,
    token_endpoint: &str,
    authorization: &str,
    form: &HashMap<&str, &str>,
) -> Result<PostOutcome, ApiError> {
    let guarded = crate::outbound::guard(
        token_endpoint,
        443,
        state.config.allow_private_outbound,
        state.config.production,
    )
    .await
    .map_err(|refusal| {
        ApiError::problem(
            kinds::INVALID_REQUEST,
            format!("oauth.token_endpoint: {}", refusal.detail()),
        )
    })?;
    let client = crate::outbound::client(&guarded, state.config.mcp_proxy_timeout)
        .map_err(ApiError::internal)?;
    let mut request = client
        .post(guarded.url.clone())
        .header("accept", "application/json");
    if !authorization.is_empty() {
        request = request.header("authorization", authorization);
    }
    let response = request.form(form).send().await.map_err(|err| {
        ApiError::problem(
            kinds::UNAVAILABLE,
            format!(
                "the token endpoint could not be reached: {}",
                err.without_url()
            ),
        )
    })?;
    if response.status().as_u16() == 401 {
        return Ok(PostOutcome::Unauthorised);
    }
    if !response.status().is_success() {
        return Err(ApiError::problem(
            kinds::UNAVAILABLE,
            format!("the token endpoint answered {}", response.status().as_u16()),
        ));
    }
    let body: Value = response.json().await.map_err(|err| {
        ApiError::problem(
            kinds::UNAVAILABLE,
            format!("the token endpoint returned no JSON: {}", err.without_url()),
        )
    })?;
    Ok(PostOutcome::Body(body))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The challenge is base64url of the SHA-256 digest, unpadded — the value providers compare.
    #[test]
    fn the_pkce_challenge_matches_the_reference_encoding() {
        // RFC 7636 Appendix B's verifier and its S256 challenge.
        let challenge = pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert!(!challenge.contains('='), "base64url output is unpadded");
    }

    #[test]
    fn query_values_are_percent_encoded() {
        assert_eq!(urlencode("a b/c"), "a%20b%2Fc");
        assert_eq!(urlencode("openid profile"), "openid%20profile");
    }
}
