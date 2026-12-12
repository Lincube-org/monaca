//! The MCP data plane — R3.
//!
//! `ANY /t/{tenant}/mcp/{server}[/{*path}]` is a governed reverse proxy in front of an external MCP
//! server. It does four things, in this order, and refuses rather than guesses at every step:
//!
//! 1. **Authenticate the caller.** A tenant access token (`at+jwt`) is verified against the tenant
//!    JWKS, its issuer must be the tenant's, and the account behind it must still be live. The
//!    proxy never accepts the SSO cookie: an agent token is the only thing that may reach a tool.
//! 2. **Authorize the tool.** A `tools/call` names a tool in `tool_scopes`; one that is not
//!    configured cannot be called at all (`MONACA_TOOL_UNKNOWN`), and one whose scopes the token
//!    does not carry is `MONACA_INSUFFICIENT_SCOPE`. Every other JSON-RPC method passes through.
//! 3. **Attach the upstream credential.** `static_header` adds the tenant's sealed headers;
//!    `oauth` presents the caller's own Token Vault token, refreshing it when it has expired. No
//!    token means `401` with the URL that fixes it, never an anonymous call.
//! 4. **Forward without leaking identity.** The caller's `Authorization` and `Cookie` are dropped,
//!    hop-by-hop headers are dropped, and — when the server asks for it — a 60-second `at+jwt`
//!    naming the account, the agent and the tool's scopes is added as `X-Monaca-Identity`.
//!
//! The audit chain is the record of the decision: `tool.invoked` is written *before* the call, so a
//! proxy that dies mid-flight still left evidence of what it was about to do, and a failed append is
//! a `503` — the same rule the governed agent-tool path follows.

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::{McpServerRow, McpUpstreamTokenWrite, TenantRow};
use monaca_types::{AccountId, AgentId, EventId, OrgId, TypedId};
use serde_json::{Value, json};
use time::Duration;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::state::AppState;

/// The lifetime of the identity token handed upstream. Short by design: it is a statement about one
/// call, and the token is minted per request.
const IDENTITY_TTL: Duration = Duration::seconds(60);

/// Headers that belong to one hop and must not be forwarded (RFC 7230 §6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
    // Never forwarded: the caller's own credentials are for this server, not for the upstream.
    "authorization",
    "dpop",
    "cookie",
];

/// The caller a verified access token describes.
struct Caller {
    account_id: AccountId,
    /// The agent the token was delegated to, when it carries `act.sub`.
    agent_id: Option<Uuid>,
    /// The organisation the token was issued for.
    org_id: Uuid,
    /// The scopes the token carries.
    scopes: Vec<String>,
    /// The token id, so the audit row can name the credential.
    jti: String,
    /// The full claim set, for the identity token.
    claims: Value,
}

/// `ANY /t/{tenant}/mcp/{server}`.
pub async fn proxy_root(
    State(state): State<Arc<AppState>>,
    Path((tenant, server)): Path<(String, String)>,
    method: Method,
    headers: HeaderMap,
    query: RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    forward(&state, &tenant, &server, "", &method, &headers, query, &body).await
}

/// `ANY /t/{tenant}/mcp/{server}/{*path}`.
pub async fn proxy_path(
    State(state): State<Arc<AppState>>,
    Path((tenant, server, rest)): Path<(String, String, String)>,
    method: Method,
    headers: HeaderMap,
    query: RawQuery,
    body: Bytes,
) -> Result<Response, ApiError> {
    forward(&state, &tenant, &server, &rest, &method, &headers, query, &body).await
}

async fn forward(
    state: &Arc<AppState>,
    tenant_slug: &str,
    server_name: &str,
    rest: &str,
    method: &Method,
    headers: &HeaderMap,
    query: RawQuery,
    body: &Bytes,
) -> Result<Response, ApiError> {
    let tenant = state.tenant(tenant_slug).await?;
    let caller = authenticate(state, &tenant, headers).await?;
    let server = state
        .store
        .mcp_server_by_name(&tenant, server_name)
        .await?
        .ok_or_else(|| ApiError::not_found("mcp server"))?;
    if !server.enabled {
        return Err(ApiError::problem(
            kinds::STATE_CONFLICT,
            "this MCP server is disabled",
        ));
    }

    // --- 2. which tool, and may this token call it -------------------------------------------
    let payload: Option<Value> = serde_json::from_slice(body).ok();
    let call = payload.as_ref().and_then(tool_call);
    let required_scopes = match &call {
        Some(tool) => match server.tool_scopes.get(tool).and_then(Value::as_array) {
            Some(scopes) => scopes
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>(),
            None => {
                audit_tool(
                    state,
                    &tenant,
                    &caller,
                    &server,
                    "tool.denied",
                    json!({ "server": server.name, "tool": tool, "reason": "unknown_tool" }),
                )
                .await;
                return Err(ApiError::problem(
                    kinds::TOOL_UNKNOWN,
                    format!("`{tool}` is not a tool this server exposes"),
                ));
            }
        },
        // A method that names no tool (`initialize`, `tools/list`) carries no tool scope; the
        // token's own scopes travel in the identity token instead.
        None => Vec::new(),
    };
    if let Some(missing) = required_scopes
        .iter()
        .find(|scope| !caller.scopes.iter().any(|held| held == *scope))
    {
        let tool = call.clone().unwrap_or_default();
        audit_tool(
            state,
            &tenant,
            &caller,
            &server,
            "tool.denied",
            json!({
                "server": server.name,
                "tool": tool,
                "reason": "insufficient_scope",
                "missing": missing,
            }),
        )
        .await;
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            format!("this tool requires `{missing}`"),
        ));
    }

    // --- 3. the upstream credential -----------------------------------------------------------
    let mut upstream_headers: Vec<(String, String)> = Vec::new();
    match server.upstream_auth.as_str() {
        "static_header" => {
            if let Some(sealed) = server.static_headers_enc.as_deref() {
                let plaintext = state.open_tenant(&tenant, sealed)?;
                let decoded: Value = serde_json::from_slice(&plaintext)
                    .map_err(|err| ApiError::internal(format!("static headers: {err}")))?;
                if let Some(object) = decoded.as_object() {
                    for (key, value) in object {
                        if let Some(value) = value.as_str() {
                            upstream_headers.push((key.clone(), value.to_owned()));
                        }
                    }
                }
            }
        }
        "oauth" => {
            let token = upstream_token(state, &tenant, &server, &caller).await?;
            upstream_headers.push(("authorization".to_owned(), format!("Bearer {token}")));
        }
        _ => {}
    }

    // --- 4. forward ---------------------------------------------------------------------------
    let scope_claim = if required_scopes.is_empty() {
        caller.scopes.join(" ")
    } else {
        required_scopes.join(" ")
    };
    if server.identity_mode == "jwt" {
        let identity = mint_identity(state, &tenant, &caller, &server, &scope_claim).await?;
        upstream_headers.push(("x-monaca-identity".to_owned(), format!("Bearer {identity}")));
        upstream_headers.push(("x-monaca-tenant".to_owned(), tenant.slug.clone()));
        if let Some(org) = caller.claims.get("org").and_then(Value::as_str) {
            upstream_headers.push(("x-monaca-org".to_owned(), org.to_owned()));
        }
    }

    if let Some(tool) = call.as_deref() {
        // Before the call, not after: a proxy that dies mid-flight must still have said what it
        // was about to do, and a chain that cannot record it must not make the call at all.
        let event = tool_event(
            state,
            &caller,
            &server,
            "tool.invoked",
            json!({
                "server": server.name,
                "tool": tool,
                "scopes": required_scopes,
                "aud": server.name,
            }),
        );
        state
            .audit_org(&org_ctx(state, &tenant, caller.org_id).await?, &event)
            .await
            .map_err(|err| {
                ApiError::problem(
                    kinds::UNAVAILABLE,
                    format!("the tool call could not be audited: {err}"),
                )
            })?;
    }

    let mut target = server.url.trim_end_matches('/').to_owned();
    if !rest.is_empty() {
        target.push('/');
        target.push_str(rest.trim_start_matches('/'));
    }
    if let Some(query) = query.0.as_deref().filter(|query| !query.is_empty()) {
        target.push('?');
        target.push_str(query);
    }
    let guarded = crate::outbound::guard(&target, 443, state.config.allow_private_outbound)
        .await
        .map_err(|refusal| {
            ApiError::problem(
                kinds::INVALID_REQUEST,
                format!("mcp server url: {}", refusal.detail()),
            )
        })?;
    let client = crate::outbound::client(&guarded, state.config.mcp_proxy_timeout)
        .map_err(ApiError::internal)?;

    let mut request = client.request(
        reqwest::Method::from_bytes(method.as_str().as_bytes()).map_err(|_| {
            ApiError::problem(kinds::INVALID_REQUEST, "unsupported HTTP method")
        })?,
        guarded.url.clone(),
    );
    for (name, value) in headers.iter() {
        let name = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str()) {
            continue;
        }
        let Ok(value) = value.to_str() else {
            continue;
        };
        request = request.header(name, value);
    }
    for (name, value) in &upstream_headers {
        request = request.header(name.as_str(), value.as_str());
    }
    let response = request.body(body.clone()).send().await.map_err(|err| {
        ApiError::problem(
            kinds::UPSTREAM_UNAVAILABLE,
            format!("the MCP server could not be reached: {err}"),
        )
    })?;

    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    let bytes = response.bytes().await.map_err(|err| {
        ApiError::problem(
            kinds::UPSTREAM_UNAVAILABLE,
            format!("the MCP server's response was not readable: {err}"),
        )
    })?;

    if let Some(tool) = call.as_deref() {
        // After the response, and deliberately non-blocking: the call already happened, so failing
        // to write its completion must not turn a delivered result into an error.
        let event = tool_event(
            state,
            &caller,
            &server,
            "tool.completed",
            json!({
                "server": server.name,
                "tool": tool,
                "status": status.as_u16(),
            }),
        );
        match org_ctx(state, &tenant, caller.org_id).await {
            Ok(ctx) => {
                if let Err(err) = state.audit_org(&ctx, &event).await {
                    tracing::warn!(%err, "could not append tool.completed");
                }
            }
            Err(err) => tracing::warn!(%err, "could not resolve the org for tool.completed"),
        }
    }

    let mut response = Response::new(axum::body::Body::from(bytes));
    *response.status_mut() =
        StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
    if let Some(content_type) = content_type
        && let Ok(value) = axum::http::HeaderValue::from_str(&content_type)
    {
        response
            .headers_mut()
            .insert(axum::http::header::CONTENT_TYPE, value);
    }
    Ok(response)
}

/// The tool a JSON-RPC body calls, when it is a `tools/call`.
fn tool_call(payload: &Value) -> Option<String> {
    if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return None;
    }
    if payload.get("method").and_then(Value::as_str) != Some("tools/call") {
        return None;
    }
    payload
        .get("params")
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

/// Verify the caller's access token and check that the account behind it is still live.
async fn authenticate(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    headers: &HeaderMap,
) -> Result<Caller, ApiError> {
    let refusal = || {
        ApiError::bearer(
            401,
            "invalid_token",
            "a valid access token is required",
        )
    };
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| {
            value
                .strip_prefix("Bearer ")
                .or_else(|| value.strip_prefix("DPoP "))
        })
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .ok_or_else(refusal)?;
    let jwks = state.jwks(tenant).await?;
    let claims =
        monaca_crypto::verify_jws(token, &jwks, "at+jwt").map_err(|_| refusal())?;
    if claims.get("iss").and_then(Value::as_str) != Some(tenant.issuer.as_str()) {
        return Err(refusal());
    }
    let account_id = claims
        .get("sub")
        .and_then(Value::as_str)
        .and_then(|raw| AccountId::parse(raw).ok())
        .ok_or_else(refusal)?;
    let jti = claims
        .get("jti")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(refusal)?;
    let jti_id = Uuid::parse_str(&jti).map_err(|_| refusal())?;
    let org_id = claims
        .get("org")
        .and_then(Value::as_str)
        .and_then(|raw| OrgId::parse(raw).ok())
        .map(|org| org.uuid())
        .ok_or_else(refusal)?;

    // The same liveness answer introspection gives: a disabled account, a revoked session and a
    // revoked `jti` all end the token's usefulness, not just its expiry.
    let session_id = claims
        .get("sid")
        .and_then(Value::as_str)
        .and_then(|raw| Uuid::parse_str(raw).ok());
    let live = state
        .store
        .account_liveness(tenant, account_id, session_id, Some(jti_id))
        .await?;
    if live.is_none_or(|row| row.state != "active" || !row.session_live || row.token_revoked) {
        return Err(refusal());
    }

    let scopes = match claims.get("scope") {
        Some(Value::String(raw)) => raw.split_ascii_whitespace().map(str::to_owned).collect(),
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let agent_id = claims
        .get("act")
        .and_then(|act| act.get("sub"))
        .and_then(Value::as_str)
        .and_then(|raw| AgentId::parse(raw).ok())
        .map(|agent| agent.uuid());

    Ok(Caller {
        account_id,
        agent_id,
        org_id,
        scopes,
        jti,
        claims,
    })
}

/// The bearer token to present upstream, refreshing it when it has expired.
async fn upstream_token(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    server: &McpServerRow,
    caller: &Caller,
) -> Result<String, ApiError> {
    let not_connected = || {
        ApiError::problem(
            kinds::MCP_UPSTREAM_NOT_CONNECTED,
            format!(
                "connect this MCP server first: /t/{}/account/mcp/{}/authorize",
                tenant.slug, server.name
            ),
        )
    };
    // An agent's own connection wins; the human's is the fallback, because an agent acting for a
    // person is allowed to use the person's grant.
    let row = match caller.agent_id {
        Some(agent_id) => {
            match state
                .store
                .mcp_upstream_token(tenant, server.id, caller.account_id, Some(agent_id))
                .await?
            {
                Some(row) => Some(row),
                None => {
                    state
                        .store
                        .mcp_upstream_token(tenant, server.id, caller.account_id, None)
                        .await?
                }
            }
        }
        None => {
            state
                .store
                .mcp_upstream_token(tenant, server.id, caller.account_id, None)
                .await?
        }
    };
    let Some(row) = row else {
        return Err(not_connected());
    };

    let expired = row
        .expires_at
        .is_some_and(|at| at <= state.now() + Duration::seconds(30));
    let sealed = if expired {
        let Some(refresh_sealed) = row.refresh_token_enc.as_deref() else {
            return Err(not_connected());
        };
        let refresh = String::from_utf8(state.open_tenant(tenant, refresh_sealed)?)
            .map_err(|err| ApiError::internal(format!("refresh token: {err}")))?;
        let granted =
            crate::mcp_connect::refresh_upstream(state, tenant, server, &refresh).await?;
        state
            .store
            .upsert_mcp_upstream_token(
                tenant,
                server.id,
                caller.account_id,
                row.agent_id,
                &McpUpstreamTokenWrite {
                    access_token_enc: granted.access_token_enc.clone(),
                    refresh_token_enc: granted.refresh_token_enc.clone(),
                    expires_at: granted.expires_at,
                    scopes: granted.scopes.clone(),
                },
            )
            .await?;
        granted.access_token_enc
    } else {
        row.access_token_enc
    };
    let token = String::from_utf8(state.open_tenant(tenant, &sealed)?)
        .map_err(|err| ApiError::internal(format!("access token: {err}")))?;
    Ok(token)
}

/// Mint the 60-second `at+jwt` that tells the upstream who is calling.
async fn mint_identity(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    caller: &Caller,
    server: &McpServerRow,
    scope: &str,
) -> Result<String, ApiError> {
    let now = state.now();
    let mut claims = json!({
        "iss": tenant.issuer,
        "sub": caller.account_id.to_typed_string(),
        "aud": server.name,
        "org": caller.claims.get("org").cloned().unwrap_or(Value::Null),
        "scope": scope,
        "jti": Uuid::now_v7().to_string(),
        "iat": now.unix_timestamp(),
        "exp": (now + IDENTITY_TTL).unix_timestamp(),
        // The caller's token id, so an upstream log can be correlated with this tenant's chain.
        "azp_jti": caller.jti,
    });
    if let Some(act) = caller.claims.get("act") {
        claims["act"] = act.clone();
    }
    let key = state.signing_key(tenant).await?;
    key.sign("at+jwt", &claims)
        .map_err(|err| ApiError::internal(format!("identity token: {err}")))
}

/// The organisation context an audit append needs.
async fn org_ctx(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    org_id: Uuid,
) -> Result<monaca_types::OrgCtx, ApiError> {
    let org = state
        .store
        .org_by_id(tenant, OrgId::from_uuid(org_id))
        .await?;
    Ok(org.ctx(tenant))
}

/// One MCP audit event, with the account as actor and the tool as subject.
fn tool_event(
    state: &AppState,
    caller: &Caller,
    server: &McpServerRow,
    action: &str,
    payload: Value,
) -> AuditEvent {
    let mut payload = payload;
    if let Some(object) = payload.as_object_mut() {
        object.insert("jti".into(), json!(caller.jti));
        if let Some(agent) = caller.agent_id {
            object.insert(
                "agent_id".into(),
                json!(AgentId::from_uuid(agent).to_typed_string()),
            );
        }
    }
    AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: action.to_owned(),
        actor_chain: vec![AuditActor::account(caller.account_id)],
        subject: AuditSubject {
            subject_type: AuditActorType::Tool,
            id: payload
                .get("tool")
                .and_then(Value::as_str)
                .map(|tool| format!("{}:{}", server.name, tool)),
        },
        decision: if action == "tool.denied" {
            AuditDecision::Deny
        } else {
            AuditDecision::Allow
        },
        grant_id: None,
        jti: Some(caller.jti.clone()),
        payload,
    }
}

/// Append a denial (or other non-blocking event); a failure is logged, never shown to the caller.
async fn audit_tool(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    caller: &Caller,
    server: &McpServerRow,
    action: &str,
    payload: Value,
) {
    let event = tool_event(state, caller, server, action, payload);
    match org_ctx(state, tenant, caller.org_id).await {
        Ok(ctx) => {
            if let Err(err) = state.audit_org(&ctx, &event).await {
                tracing::warn!(%err, %action, "could not append an MCP audit event");
            }
        }
        Err(err) => tracing::warn!(%err, %action, "could not resolve the org for an MCP event"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only a `tools/call` names a tool; every other method must pass through unchecked.
    #[test]
    fn a_tool_is_read_only_from_tools_call() {
        let call = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "search", "arguments": {} },
        });
        assert_eq!(tool_call(&call).as_deref(), Some("search"));

        let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        assert_eq!(tool_call(&list), None);

        let wrong_version = json!({
            "jsonrpc": "1.0",
            "method": "tools/call",
            "params": { "name": "search" },
        });
        assert_eq!(tool_call(&wrong_version), None);
    }

    /// The caller's own credentials must never be forwarded upstream.
    #[test]
    fn the_caller_credentials_are_hop_by_hop_for_this_proxy() {
        assert!(HOP_BY_HOP.contains(&"authorization"));
        assert!(HOP_BY_HOP.contains(&"cookie"));
        assert!(HOP_BY_HOP.contains(&"connection"));
    }
}
