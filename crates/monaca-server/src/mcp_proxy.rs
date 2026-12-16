//! The MCP data plane — R3.
//!
//! This Rust proxy is the explicit MCP fallback until a separately runnable MCP worker is
//! deployed. It remains the complete authorization path; no unauthenticated duplicate data plane
//! is enabled.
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

use std::collections::HashSet;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, RawQuery, State};
use axum::http::{HeaderMap, Method, StatusCode};
use axum::response::Response;
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_store::{McpServerRow, McpUpstreamTokenWrite, TenantRow};
use monaca_types::{AccountId, AgentId, EventId, GrantId, OrgId, TypedId};
use serde_json::{Value, json};
use time::Duration;
use uuid::Uuid;

use crate::error::{ApiError, kinds};
use crate::state::AppState;

/// The lifetime of the identity token handed upstream. Short by design: it is a statement about one
/// call, and the token is minted per request.
const IDENTITY_TTL: Duration = Duration::seconds(60);
/// MCP servers can return tool results, but one upstream response must not allocate without bound.
const MAX_UPSTREAM_RESPONSE_BYTES: usize = 4 * 1024 * 1024;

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
    forward(
        &state, &tenant, &server, "", &method, &headers, query, &body,
    )
    .await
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
    forward(
        &state, &tenant, &server, &rest, &method, &headers, query, &body,
    )
    .await
}

fn mcp_audience(public_base_url: &str, tenant_slug: &str, server_name: &str) -> String {
    format!(
        "{}/t/{tenant_slug}/mcp/{server_name}",
        public_base_url.trim_end_matches('/')
    )
}

/// The public URL used for DPoP `htu`; unlike the upstream URL it is stable and client-facing.
fn mcp_request_url(
    public_base_url: &str,
    tenant_slug: &str,
    server_name: &str,
    rest: &str,
    query: &RawQuery,
) -> String {
    let mut url = mcp_audience(public_base_url, tenant_slug, server_name);
    if !rest.is_empty() {
        url.push('/');
        url.push_str(rest.trim_start_matches('/'));
    }
    if let Some(query) = query.0.as_deref().filter(|query| !query.is_empty()) {
        url.push('?');
        url.push_str(query);
    }
    url
}

#[derive(Debug, Clone)]
struct ToolCall {
    name: String,
    required_scopes: Vec<String>,
    denial: Option<ToolDenial>,
}

#[derive(Debug, Clone)]
struct ToolDenial {
    reason: &'static str,
    missing: Option<String>,
}

/// Normalize a JSON-RPC object or batch into the tool calls that need policy checks.
/// Non-tool objects remain absent from the collection and are forwarded unchanged.
fn normalize_tool_calls(
    payload: &Value,
    tool_scopes: &serde_json::Map<String, Value>,
) -> Vec<ToolCall> {
    let items = match payload {
        Value::Object(_) => std::slice::from_ref(payload),
        Value::Array(items) => items.as_slice(),
        _ => &[],
    };
    items
        .iter()
        .filter_map(|item| {
            let object = item.as_object()?;
            if object.get("method").and_then(Value::as_str) != Some("tools/call") {
                return None;
            }
            let name = object
                .get("params")
                .and_then(|params| params.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
                return Some(ToolCall {
                    name,
                    required_scopes: Vec::new(),
                    denial: Some(ToolDenial {
                        reason: "invalid_jsonrpc_version",
                        missing: None,
                    }),
                });
            }
            let Some(scopes) = tool_scopes.get(&name).and_then(Value::as_array) else {
                return Some(ToolCall {
                    name,
                    required_scopes: Vec::new(),
                    denial: Some(ToolDenial {
                        reason: "unknown_tool",
                        missing: None,
                    }),
                });
            };
            let required_scopes = scopes
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
            Some(ToolCall {
                name,
                required_scopes,
                denial: None,
            })
        })
        .collect()
}

fn authorization_scheme(value: &str) -> Option<(&str, &str)> {
    let (scheme, token) = value.split_once(char::is_whitespace)?;
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    if scheme.eq_ignore_ascii_case("bearer") {
        Some(("Bearer", token))
    } else if scheme.eq_ignore_ascii_case("dpop") {
        Some(("DPoP", token))
    } else {
        None
    }
}

fn percent_decode_path(value: &str) -> Option<String> {
    fn hex_value(byte: u8) -> Option<u8> {
        match byte {
            b'0'..=b'9' => Some(byte - b'0'),
            b'a'..=b'f' => Some(byte - b'a' + 10),
            b'A'..=b'F' => Some(byte - b'A' + 10),
            _ => None,
        }
    }

    let input = value.as_bytes();
    let mut decoded = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'%' {
            let high = hex_value(*input.get(index + 1)?)?;
            let low = hex_value(*input.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(input[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

fn safe_upstream_path(base_url: &str, target: &str, rest: &str) -> bool {
    let lowercase_rest = rest.to_ascii_lowercase();
    if rest.contains('\\')
        || lowercase_rest.contains("%2f")
        || lowercase_rest.contains("%5c")
        || lowercase_rest.contains("%25")
    {
        return false;
    }
    let Some(decoded_rest) = percent_decode_path(rest) else {
        return false;
    };
    if decoded_rest.contains('\\')
        || decoded_rest
            .split('/')
            .any(|segment| segment == "." || segment == "..")
    {
        return false;
    }

    let (Ok(base), Ok(target)) = (reqwest::Url::parse(base_url), reqwest::Url::parse(target))
    else {
        return false;
    };
    let base_path = base.path().trim_end_matches('/');
    let target_path = target.path();
    target_path == base_path
        || target_path
            .strip_prefix(base_path)
            .is_some_and(|suffix| suffix.starts_with('/'))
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
    // Resolve the resource before authentication. The resource URL is the audience boundary, not
    // the mutable upstream name, and is needed by both JWT and DPoP verification.
    let tenant = state.tenant(tenant_slug).await?;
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
    let expected_audience = mcp_audience(&state.config.public_base_url, &tenant.slug, &server.name);
    let public_url = mcp_request_url(
        &state.config.public_base_url,
        &tenant.slug,
        &server.name,
        rest,
        &query,
    );
    let caller = authenticate(
        state,
        &tenant,
        method,
        &public_url,
        &expected_audience,
        headers,
    )
    .await?;

    let payload = if body.iter().all(u8::is_ascii_whitespace) {
        // Streamable HTTP GET/notification probes may have no JSON body; leave those non-tool
        // requests to the upstream protocol handler rather than turning an absent body into a
        // proxy-level parse failure.
        Value::Null
    } else {
        match serde_json::from_slice::<Value>(body) {
            Ok(value) => value,
            Err(_) if body.iter().find(|byte| !byte.is_ascii_whitespace()) == Some(&b'[') => {
                return Err(ApiError::problem(
                    kinds::INVALID_REQUEST,
                    "the JSON-RPC batch is malformed",
                ));
            }
            Err(_) => {
                return Err(ApiError::problem(
                    kinds::INVALID_REQUEST,
                    "the JSON-RPC body is malformed",
                ));
            }
        }
    };
    if matches!(&payload, Value::Array(items) if items.is_empty()) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the JSON-RPC batch is empty",
        ));
    }
    if matches!(&payload, Value::Array(items) if items.iter().any(|item| !item.is_object())) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the JSON-RPC batch contains an invalid item",
        ));
    }
    let empty_scopes = serde_json::Map::new();
    let tool_scopes = server.tool_scopes.as_object().unwrap_or(&empty_scopes);
    let evaluated = normalize_tool_calls(&payload, tool_scopes)
        .into_iter()
        .map(|mut call| {
            if call.denial.is_none() {
                call.denial = call
                    .required_scopes
                    .iter()
                    .find(|scope| !caller.scopes.iter().any(|held| held == *scope))
                    .map(|missing| ToolDenial {
                        reason: "insufficient_scope",
                        missing: Some(missing.clone()),
                    });
            }
            call
        })
        .collect::<Vec<_>>();
    let denied = evaluated
        .iter()
        .filter_map(|call| call.denial.as_ref().map(|denial| (call, denial)))
        .collect::<Vec<_>>();
    if !denied.is_empty() {
        for (call, denial) in denied {
            audit_tool(
                state,
                &tenant,
                &caller,
                &server,
                "tool.denied",
                json!({
                    "server": server.name,
                    "tool": call.name,
                    "reason": denial.reason,
                    "missing": denial.missing,
                    "aud": expected_audience,
                }),
            )
            .await;
        }
        let (reason, detail) = evaluated
            .iter()
            .find_map(|call| {
                call.denial
                    .as_ref()
                    .map(|denial| (denial.reason, denial.missing.clone()))
            })
            .unwrap_or(("unknown_tool", None));
        return Err(ApiError::problem(
            match reason {
                "insufficient_scope" => kinds::INSUFFICIENT_SCOPE,
                "invalid_jsonrpc_version" => kinds::INVALID_REQUEST,
                _ => kinds::TOOL_UNKNOWN,
            },
            match (reason, detail) {
                ("insufficient_scope", Some(missing)) => {
                    format!("this tool requires `{missing}`")
                }
                ("invalid_jsonrpc_version", _) => {
                    "tools/call must use JSON-RPC version 2.0".to_owned()
                }
                _ => "this tool is not exposed by the server".to_owned(),
            },
        ));
    }

    let invoked = evaluated;
    // `tool.invoked` is a precondition for every upstream call. Do all appends before refreshing an
    // upstream credential or sending the request, so a batch can never be partially forwarded.
    if !invoked.is_empty() {
        for call in &invoked {
            let event = tool_event(
                state,
                &caller,
                &server,
                "tool.invoked",
                json!({ "server": server.name, "tool": call.name, "scopes": call.required_scopes, "aud": expected_audience }),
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
    }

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
    let required_scopes = invoked
        .iter()
        .flat_map(|call| call.required_scopes.iter().cloned())
        .collect::<Vec<_>>();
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

    let mut target = server.url.trim_end_matches('/').to_owned();
    if !rest.is_empty() {
        target.push('/');
        target.push_str(rest.trim_start_matches('/'));
    }
    if let Some(query) = query.0.as_deref().filter(|query| !query.is_empty()) {
        target.push('?');
        target.push_str(query);
    }
    if !safe_upstream_path(&server.url, &target, rest) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the MCP request path is outside the configured server path",
        ));
    }
    let guarded = crate::outbound::guard(
        &target,
        443,
        state.config.allow_private_outbound,
        state.config.production,
    )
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
        reqwest::Method::from_bytes(method.as_str().as_bytes())
            .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "unsupported HTTP method"))?,
        guarded.url.clone(),
    );
    let connection_headers = headers
        .get_all(axum::http::header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .collect::<HashSet<_>>();
    for (name, value) in headers.iter() {
        let name = name.as_str().to_ascii_lowercase();
        if HOP_BY_HOP.contains(&name.as_str())
            || name == "forwarded"
            || name.starts_with("x-forwarded-")
            || name.starts_with("x-monaca-")
            || connection_headers.contains(&name)
        {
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
            format!("the MCP server could not be reached: {}", err.without_url()),
        )
    })?;
    let status = response.status();
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if response
        .content_length()
        .is_some_and(|length| length > MAX_UPSTREAM_RESPONSE_BYTES as u64)
    {
        return Err(ApiError::problem(
            kinds::UPSTREAM_UNAVAILABLE,
            "the MCP server's response exceeds the configured size limit",
        ));
    }
    let mut bytes = Vec::new();
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        ApiError::problem(
            kinds::UPSTREAM_UNAVAILABLE,
            format!(
                "the MCP server's response was not readable: {}",
                err.without_url()
            ),
        )
    })? {
        if bytes.len().saturating_add(chunk.len()) > MAX_UPSTREAM_RESPONSE_BYTES {
            return Err(ApiError::problem(
                kinds::UPSTREAM_UNAVAILABLE,
                "the MCP server's response exceeds the configured size limit",
            ));
        }
        bytes.extend_from_slice(&chunk);
    }

    for call in &invoked {
        let event = tool_event(
            state,
            &caller,
            &server,
            "tool.completed",
            json!({ "server": server.name, "tool": call.name, "status": status.as_u16(), "aud": expected_audience }),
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

/// Verify the caller's access token, resource audience and sender-constrained proof.
async fn authenticate(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    method: &Method,
    public_url: &str,
    expected_audience: &str,
    headers: &HeaderMap,
) -> Result<Caller, ApiError> {
    let refusal = || ApiError::bearer(401, "invalid_token", "a valid access token is required");
    let (scheme, token) = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(authorization_scheme)
        .ok_or_else(refusal)?;
    let jwks = state.jwks(tenant).await?;
    let claims = monaca_crypto::verify_jws_with_audience(token, &jwks, "at+jwt", expected_audience)
        .map_err(|_| refusal())?;
    if claims.get("iss").and_then(Value::as_str) != Some(tenant.issuer.as_str()) {
        return Err(refusal());
    }
    let proof = crate::oauth::verify_resource_proof(
        state,
        tenant,
        headers,
        method.as_str(),
        public_url,
        token,
    )
    .await?;
    if scheme == "DPoP" && proof.is_none() {
        return Err(refusal());
    }
    let bound_jkt = match claims.get("cnf").and_then(|cnf| cnf.get("jkt")) {
        None => None,
        Some(Value::String(value)) if !value.trim().is_empty() => Some(value.as_str()),
        Some(_) => return Err(refusal()),
    };
    monaca_oidc::check_binding(bound_jkt, proof.as_ref()).map_err(|_| refusal())?;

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
    let agent_id = match claims.get("act") {
        None => None,
        Some(act) => {
            let raw = act.get("sub").and_then(Value::as_str).ok_or_else(refusal)?;
            Some(AgentId::parse(raw).map_err(|_| refusal())?.uuid())
        }
    };
    if let Some(agent_id) = agent_id {
        let grant_id = GrantId::parse(
            claims
                .get("grant_id")
                .and_then(Value::as_str)
                .ok_or_else(refusal)?,
        )
        .map_err(|_| refusal())?;
        let org = state
            .store
            .org_by_id(tenant, OrgId::from_uuid(org_id))
            .await
            .map_err(|_| refusal())?;
        let mut tx = state
            .store
            .begin_org(&org.ctx(tenant))
            .await
            .map_err(|_| refusal())?;
        let agent = state
            .store
            .agent(&mut *tx, AgentId::from_uuid(agent_id))
            .await
            .map_err(|_| refusal())?;
        let grant = state
            .store
            .grant(&mut *tx, grant_id)
            .await
            .map_err(|_| refusal())?;
        let now = state.now();
        let valid = agent.is_some_and(|row| row.state == "active")
            && grant.is_some_and(|row| {
                row.agent_id == agent_id
                    && row.account_id == account_id.uuid()
                    && row.revoked_at.is_none()
                    && row.expires_at.is_none_or(|expiry| expiry > now)
                    && row.resource == expected_audience
            });
        tx.rollback().await.map_err(|_| refusal())?;
        if !valid {
            return Err(refusal());
        }
    }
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
        let granted = crate::mcp_connect::refresh_upstream(state, tenant, server, &refresh).await?;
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
        "aud": mcp_audience(&state.config.public_base_url, &tenant.slug, &server.name),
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
        jti: Uuid::parse_str(&caller.jti).ok(),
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

    /// Only a `tools/call` names a tool; every other method passes through without a tool decision.
    #[test]
    fn a_tool_is_normalized_from_tools_call() {
        let call = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": { "name": "search", "arguments": {} },
        });
        let scopes = serde_json::Map::from_iter([(String::from("search"), json!([]))]);
        let calls = normalize_tool_calls(&call, &scopes);
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].name, "search");
        assert!(calls[0].denial.is_none());

        let list = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
        assert!(normalize_tool_calls(&list, &scopes).is_empty());

        let wrong_version = json!({
            "jsonrpc": "1.0",
            "method": "tools/call",
            "params": { "name": "search" },
        });
        let calls = normalize_tool_calls(&wrong_version, &scopes);
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0].denial.as_ref().map(|denial| denial.reason),
            Some("invalid_jsonrpc_version")
        );
    }

    #[test]
    fn an_upstream_path_cannot_escape_its_configured_base() {
        assert!(safe_upstream_path(
            "https://mcp.example.test/api",
            "https://mcp.example.test/api/tools/call",
            "tools/call",
        ));
        assert!(!safe_upstream_path(
            "https://mcp.example.test/api",
            "https://mcp.example.test/api/../admin",
            "../admin",
        ));
        assert!(!safe_upstream_path(
            "https://mcp.example.test/api",
            "https://mcp.example.test/api/%2e%2e/admin",
            "%2e%2e/admin",
        ));
        assert!(!safe_upstream_path(
            "https://mcp.example.test/api",
            "https://mcp.example.test/api/tools%2fadmin",
            "tools%2fadmin",
        ));
    }

    /// The caller's own credentials must never be forwarded upstream.
    #[test]
    fn the_caller_credentials_are_hop_by_hop_for_this_proxy() {
        assert!(HOP_BY_HOP.contains(&"authorization"));
        assert!(HOP_BY_HOP.contains(&"cookie"));
        assert!(HOP_BY_HOP.contains(&"connection"));
    }

    #[test]
    fn audience_is_the_stable_public_resource_url() {
        assert_eq!(
            mcp_audience("https://id.example/", "acme", "calendar"),
            "https://id.example/t/acme/mcp/calendar"
        );
    }

    #[test]
    fn authorization_scheme_is_case_insensitive() {
        assert_eq!(
            authorization_scheme("bEaReR token"),
            Some(("Bearer", "token"))
        );
        assert_eq!(authorization_scheme("DPOP token"), Some(("DPoP", "token")));
        assert_eq!(authorization_scheme("Basic token"), None);
        assert_eq!(authorization_scheme("Bearer"), None);
    }

    #[test]
    fn batch_normalization_keeps_all_tool_items_for_one_decision() {
        let payload = json!([
            {"jsonrpc":"2.0", "id":1, "method":"tools/call", "params":{"name":"read"}},
            {"jsonrpc":"2.0", "id":2, "method":"tools/list"},
            {"jsonrpc":"2.0", "id":3, "method":"tools/call", "params":{"name":"delete"}}
        ]);
        let scopes = serde_json::Map::from_iter([("read".to_owned(), json!(["mcp:read"]))]);
        let calls = normalize_tool_calls(&payload, &scopes);
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].name, "read");
        assert!(calls[0].denial.is_none());
        assert_eq!(calls[1].name, "delete");
        assert_eq!(
            calls[1].denial.as_ref().map(|denial| denial.reason),
            Some("unknown_tool")
        );
    }
}
