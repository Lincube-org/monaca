//! External MCP server registry — R3.
//!
//! An MCP server is reached through `/t/{tenant}/mcp/{name}`, so this module is the *registry* the
//! proxy reads: what the upstream URL is, how to authenticate to it, which scopes each tool demands
//! and whether a verified identity is minted for it. The data plane lives in `mcp_proxy`, the
//! browser-borne OAuth connect in `mcp_connect`.
//!
//! Two invariants run through every handler:
//!
//! * A secret is write-only. `static_headers` and `oauth.client_secret` go in sealed, and a read
//!   reports `secret_set` / `client_secret_set` booleans — never the value, never a null
//!   placeholder that a console might render as "present".
//! * A tool's required scopes are validated against the same `valid_scope` rule the rest of the
//!   system uses, at write time. A typo would otherwise become a tool nobody can ever call.

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_crypto::seal;
use monaca_oidc::{is_absolute_http_url, valid_scope};
use monaca_store::{McpServerRow, NewMcpServer, TenantRow};
use monaca_types::EventId;
use serde_json::{Map, Value, json};

use crate::error::{ApiError, kinds};
use crate::management::{
    AdminPrincipal, ManagementAccess, ManagementFamily, authorize_admin_family, ts,
};
use crate::state::AppState;

/// The transports this build speaks.
const TRANSPORTS: &[&str] = &["streamable_http"];
/// The upstream authentication modes.
const UPSTREAM_AUTH: &[&str] = &["none", "static_header", "oauth"];
/// The identity modes.
const IDENTITY_MODES: &[&str] = &["none", "jwt"];

fn invalid(detail: impl Into<String>) -> ApiError {
    ApiError::problem(kinds::INVALID_REQUEST, detail)
}

fn ensure_production_https(state: &AppState, url: &str) -> Result<(), ApiError> {
    if state.config.production && !crate::outbound::is_https(url) {
        return Err(invalid(
            "MCP upstream endpoints must use https in production",
        ));
    }
    Ok(())
}

/// `^[a-z][a-z0-9-]{0,39}$` — the slug in the proxy path.
fn valid_name(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let Some(first) = bytes.first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.len() <= 40
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-')
}

/// `GET /v1/mcp-servers`.
#[utoipa::path(
    get,
    path = "/v1/mcp-servers",
    tag = "mcp",
    summary = "List the registered MCP servers",
    responses((status = 200, description = "The registry. Secrets are reported as presence only.", body = McpServerList))
)]
pub async fn list_mcp_servers(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<McpServerList>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Mcp,
    )
    .await?;
    let rows = state.store.mcp_servers(&tenant).await?;
    Ok(Json(McpServerList {
        items: rows.iter().map(McpServerView::from_row).collect(),
        next: None,
    }))
}

/// `POST /v1/mcp-servers`.
#[utoipa::path(
    post,
    path = "/v1/mcp-servers",
    tag = "mcp",
    summary = "Register an external MCP server",
    responses(
        (status = 201, description = "The registered server.", body = McpServerView),
        (status = 400, description = "An invalid name, URL, transport or secret configuration.")
    )
)]
pub async fn create_mcp_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Mcp,
    )
    .await?;
    let new = parse_server(&state, &tenant, &body, None)?;
    let row = state
        .store
        .create_mcp_server(&tenant, &new)
        .await
        .map_err(|err| match err {
            monaca_store::StoreError::AlreadyExists { .. } => ApiError::problem(
                kinds::INVALID_REQUEST,
                "an MCP server with this name exists",
            ),
            other => ApiError::from(other),
        })?;
    audit_mcp_server(&state, &tenant, &admin, "mcp_server.created", &row).await;
    Ok((StatusCode::CREATED, Json(McpServerView::from_row(&row))).into_response())
}

/// `GET /v1/mcp-servers/{name}`.
#[utoipa::path(
    get,
    path = "/v1/mcp-servers/{name}",
    tag = "mcp",
    summary = "Read one MCP server",
    params(("name" = String, Path, description = "The registry name.")),
    responses(
        (status = 200, description = "The server. Secrets are reported as presence only.", body = McpServerView),
        (status = 404, description = "No such server in this tenant.")
    )
)]
pub async fn get_mcp_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<Json<McpServerView>, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Mcp,
    )
    .await?;
    let row = state
        .store
        .mcp_server_by_name(&tenant, &name)
        .await?
        .ok_or_else(|| ApiError::not_found("mcp server"))?;
    Ok(Json(McpServerView::from_row(&row)))
}

/// `PATCH /v1/mcp-servers/{name}`.
#[utoipa::path(
    patch,
    path = "/v1/mcp-servers/{name}",
    tag = "mcp",
    summary = "Update one MCP server",
    params(("name" = String, Path, description = "The registry name.")),
    responses(
        (status = 200, description = "The updated server.", body = McpServerView),
        (status = 400, description = "An invalid field, or an attempt to change the name."),
        (status = 404, description = "No such server in this tenant.")
    )
)]
pub async fn update_mcp_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> Result<Json<McpServerView>, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Mcp,
    )
    .await?;
    let existing = state
        .store
        .mcp_server_by_name(&tenant, &name)
        .await?
        .ok_or_else(|| ApiError::not_found("mcp server"))?;
    let new = parse_server(&state, &tenant, &body, Some(&existing))?;
    let row = state
        .store
        .update_mcp_server(&tenant, &name, &new)
        .await?
        .ok_or_else(|| ApiError::not_found("mcp server"))?;
    audit_mcp_server(&state, &tenant, &admin, "mcp_server.updated", &row).await;
    Ok(Json(McpServerView::from_row(&row)))
}

/// `DELETE /v1/mcp-servers/{name}`.
#[utoipa::path(
    delete,
    path = "/v1/mcp-servers/{name}",
    tag = "mcp",
    summary = "Delete one MCP server",
    params(("name" = String, Path, description = "The registry name.")),
    responses(
        (status = 204, description = "The server, its tokens and pending connects are gone."),
        (status = 404, description = "No such server in this tenant.")
    )
)]
pub async fn delete_mcp_server(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    let (tenant, admin) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Write,
        ManagementFamily::Mcp,
    )
    .await?;
    if !state.store.delete_mcp_server(&tenant, &name).await? {
        return Err(ApiError::not_found("mcp server"));
    }
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "mcp_server.deleted".into(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({ "name": name }),
    };
    if let Err(err) = state.audit_tenant(&tenant, &event).await {
        tracing::warn!(%err, "could not append mcp_server.deleted audit event");
    }
    Ok(StatusCode::NO_CONTENT)
}

/// One MCP server as the API renders it: configuration plus presence flags, never a secret.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct McpServerView {
    /// The slug in `/t/{tenant}/mcp/{name}`.
    pub name: String,
    /// Human-readable label.
    pub display_name: String,
    /// The upstream base URL.
    pub url: String,
    /// `streamable_http`.
    pub transport: String,
    /// Whether the proxy may use it.
    pub enabled: bool,
    /// `none` | `static_header` | `oauth`.
    pub upstream_auth: String,
    /// `none` | `jwt` — whether `X-Monaca-Identity` is minted.
    pub identity_mode: String,
    /// Scopes requested at connect time.
    pub oauth_scopes: Vec<String>,
    /// Tool → the scopes a token must carry to call it.
    pub tool_scopes: Value,
    /// Whether a static header set is configured. The value itself is never returned.
    pub secret_set: bool,
    /// Whether an OAuth client secret is configured. The value itself is never returned.
    pub client_secret_set: bool,
    /// The provider's authorization endpoint.
    pub oauth_authorization_endpoint: Option<String>,
    /// The provider's token endpoint.
    pub oauth_token_endpoint: Option<String>,
    /// The client id registered with the provider.
    pub oauth_client_id: Option<String>,
    /// The tenant-relative path a browser visits to connect its own upstream account.
    pub connect_path: String,
    /// Creation time.
    pub created_at: String,
    /// Last write time.
    pub updated_at: String,
}

impl McpServerView {
    fn from_row(row: &McpServerRow) -> Self {
        Self {
            name: row.name.clone(),
            display_name: row.display_name.clone(),
            url: row.url.clone(),
            transport: row.transport.clone(),
            enabled: row.enabled,
            upstream_auth: row.upstream_auth.clone(),
            identity_mode: row.identity_mode.clone(),
            oauth_scopes: row.oauth_scopes.clone(),
            tool_scopes: row.tool_scopes.clone(),
            secret_set: row.static_headers_enc.is_some(),
            client_secret_set: row.oauth_client_secret_enc.is_some(),
            oauth_authorization_endpoint: row.oauth_authorization_endpoint.clone(),
            oauth_token_endpoint: row.oauth_token_endpoint.clone(),
            oauth_client_id: row.oauth_client_id.clone(),
            connect_path: connect_path(&row.name),
            created_at: ts(row.created_at),
            updated_at: ts(row.updated_at),
        }
    }
}

/// The list envelope every collection uses.
#[derive(Debug, serde::Serialize, utoipa::ToSchema)]
pub struct McpServerList {
    /// The registered servers.
    pub items: Vec<McpServerView>,
    /// Always `null`: the registry is not paginated.
    pub next: Option<String>,
}

/// The tenant-relative path a browser visits to connect its own upstream account.
pub fn connect_path(server: &str) -> String {
    format!("account/mcp/{server}/authorize")
}

/// Parse a create or update body into the row shape, sealing whatever secrets it carries.
///
/// `existing` supplies the values the body omitted — including the sealed ones, so a PATCH that only
/// renames a server does not wipe its credentials.
fn parse_server(
    state: &AppState,
    tenant: &TenantRow,
    body: &Value,
    existing: Option<&McpServerRow>,
) -> Result<NewMcpServer, ApiError> {
    let object = body
        .as_object()
        .ok_or_else(|| invalid("the body must be a JSON object"))?;
    let name = match object.get("name").and_then(Value::as_str).map(str::trim) {
        Some(name) if !name.is_empty() => {
            if !valid_name(name) {
                return Err(invalid(
                    "name must be 1-40 characters of lowercase letters, digits or hyphens, starting with a letter",
                ));
            }
            if existing.is_some_and(|row| row.name != name) {
                return Err(invalid(
                    "name cannot be changed; register a new MCP server instead",
                ));
            }
            name.to_owned()
        }
        _ => match existing {
            Some(row) => row.name.clone(),
            None => return Err(invalid("name is required")),
        },
    };

    let display_name = match object.get("display_name").and_then(Value::as_str) {
        Some(raw) => {
            let label = raw.trim();
            if label.is_empty() || label.chars().count() > 120 {
                return Err(invalid("display_name must be 1-120 characters"));
            }
            label.to_owned()
        }
        None => existing
            .map(|row| row.display_name.clone())
            .unwrap_or_else(|| name.clone()),
    };

    let url = match object.get("url").and_then(Value::as_str) {
        Some(raw) => {
            if !is_absolute_http_url(raw) {
                return Err(invalid("url must be an absolute http(s) URL"));
            }
            raw.trim().to_owned()
        }
        None => match existing {
            Some(row) => row.url.clone(),
            None => return Err(invalid("url is required")),
        },
    };
    ensure_production_https(state, &url)?;

    let transport = match object.get("transport").and_then(Value::as_str) {
        Some(raw) => {
            if !TRANSPORTS.contains(&raw) {
                return Err(invalid(
                    "transport must be streamable_http; other transports are not implemented",
                ));
            }
            raw.to_owned()
        }
        None => existing
            .map(|row| row.transport.clone())
            .unwrap_or_else(|| "streamable_http".to_owned()),
    };

    let enabled = object
        .get("enabled")
        .and_then(Value::as_bool)
        .or_else(|| existing.map(|row| row.enabled))
        .unwrap_or(true);

    let upstream_auth = match object.get("upstream_auth").and_then(Value::as_str) {
        Some(raw) => {
            if !UPSTREAM_AUTH.contains(&raw) {
                return Err(invalid(
                    "upstream_auth must be none, static_header or oauth",
                ));
            }
            raw.to_owned()
        }
        None => existing
            .map(|row| row.upstream_auth.clone())
            .unwrap_or_else(|| "none".to_owned()),
    };

    let identity_mode = match object.get("identity_mode").and_then(Value::as_str) {
        Some(raw) => {
            if !IDENTITY_MODES.contains(&raw) {
                return Err(invalid("identity_mode must be none or jwt"));
            }
            raw.to_owned()
        }
        None => existing
            .map(|row| row.identity_mode.clone())
            .unwrap_or_else(|| "jwt".to_owned()),
    };

    // A secret is replaced when it is named, kept when it is omitted and cleared by `null`.
    let dek = state.tenant_dek(tenant)?;
    let static_headers_enc = match object.get("static_headers") {
        None => existing.and_then(|row| row.static_headers_enc.clone()),
        Some(Value::Null) => None,
        Some(Value::Object(headers)) => {
            let mut sealed_headers = Map::new();
            for (key, value) in headers {
                let Some(value) = value.as_str() else {
                    return Err(invalid("every static header must be a string value"));
                };
                if key.is_empty() || key.len() > 120 || key.chars().any(char::is_control) {
                    return Err(invalid("a static header name is not usable"));
                }
                if value.chars().any(char::is_control) {
                    return Err(invalid(
                        "a static header value must not contain NUL or newlines",
                    ));
                }
                sealed_headers.insert(key.clone(), json!(value));
            }
            let plaintext =
                serde_json::to_vec(&Value::Object(sealed_headers)).map_err(ApiError::internal)?;
            Some(seal(&dek, &plaintext).map_err(ApiError::internal)?)
        }
        Some(_) => return Err(invalid("static_headers must be an object of string values")),
    };

    let oauth = object.get("oauth");
    let oauth_field = |key: &str| -> Option<String> {
        oauth
            .and_then(|oauth| oauth.get(key))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let oauth_authorization_endpoint = match oauth_field("authorization_endpoint") {
        Some(raw) => {
            if !is_absolute_http_url(&raw) {
                return Err(invalid(
                    "oauth.authorization_endpoint must be an absolute http(s) URL",
                ));
            }
            Some(raw)
        }
        None => existing.and_then(|row| row.oauth_authorization_endpoint.clone()),
    };
    let oauth_token_endpoint = match oauth_field("token_endpoint") {
        Some(raw) => {
            if !is_absolute_http_url(&raw) {
                return Err(invalid(
                    "oauth.token_endpoint must be an absolute http(s) URL",
                ));
            }
            Some(raw)
        }
        None => existing.and_then(|row| row.oauth_token_endpoint.clone()),
    };
    if let Some(endpoint) = oauth_authorization_endpoint.as_deref() {
        ensure_production_https(state, endpoint)?;
    }
    if let Some(endpoint) = oauth_token_endpoint.as_deref() {
        ensure_production_https(state, endpoint)?;
    }
    let oauth_client_id = match oauth_field("client_id") {
        Some(raw) => Some(raw),
        None => existing.and_then(|row| row.oauth_client_id.clone()),
    };
    let oauth_client_secret_enc = match oauth
        .and_then(|oauth| oauth.get("client_secret"))
        .and_then(Value::as_str)
    {
        Some(raw) if !raw.trim().is_empty() => Some(
            seal(&dek, raw.trim().as_bytes())
                .map_err(|err| ApiError::internal(format!("sealing the client secret: {err}")))?,
        ),
        // An explicit empty string clears it; an absent field keeps the stored one.
        Some(_) => None,
        None => existing.and_then(|row| row.oauth_client_secret_enc.clone()),
    };

    let oauth_scopes = match object.get("oauth_scopes") {
        Some(Value::Array(items)) => {
            let mut scopes = Vec::with_capacity(items.len());
            for item in items {
                let Some(scope) = item.as_str() else {
                    return Err(invalid("oauth_scopes must be an array of scope strings"));
                };
                if !valid_scope(scope) {
                    return Err(invalid(format!("`{scope}` is not a valid scope")));
                }
                scopes.push(scope.to_owned());
            }
            scopes
        }
        Some(Value::Null) => Vec::new(),
        Some(_) => return Err(invalid("oauth_scopes must be an array of scope strings")),
        None => existing
            .map(|row| row.oauth_scopes.clone())
            .unwrap_or_default(),
    };

    let tool_scopes = match object.get("tool_scopes") {
        Some(Value::Object(tools)) => {
            let mut checked = Map::new();
            for (tool, scopes) in tools {
                let Some(scopes) = scopes.as_array() else {
                    return Err(invalid(format!(
                        "tool_scopes.{tool} must be an array of scope strings"
                    )));
                };
                let mut checked_scopes = Vec::with_capacity(scopes.len());
                for scope in scopes {
                    let Some(scope) = scope.as_str() else {
                        return Err(invalid(format!(
                            "tool_scopes.{tool} must be an array of scope strings"
                        )));
                    };
                    if !valid_scope(scope) {
                        return Err(invalid(format!(
                            "`{scope}` in tool_scopes.{tool} is not a valid scope"
                        )));
                    }
                    checked_scopes.push(json!(scope));
                }
                checked.insert(tool.clone(), Value::Array(checked_scopes));
            }
            Value::Object(checked)
        }
        Some(Value::Null) => Value::Object(Map::new()),
        Some(_) => return Err(invalid("tool_scopes must be an object of tool → scopes")),
        None => existing
            .map(|row| row.tool_scopes.clone())
            .unwrap_or_else(|| Value::Object(Map::new())),
    };

    if upstream_auth == "oauth" {
        // A provider that needs `private_key_jwt` cannot be connected by this build, so the
        // registration is refused now rather than failing halfway through a browser flow.
        let complete = oauth_authorization_endpoint.is_some()
            && oauth_token_endpoint.is_some()
            && oauth_client_id.is_some()
            && oauth_client_secret_enc.is_some();
        if !complete {
            return Err(invalid(
                "upstream_auth oauth requires oauth.authorization_endpoint, oauth.token_endpoint, oauth.client_id and oauth.client_secret",
            ));
        }
    }
    if upstream_auth == "static_header" && static_headers_enc.is_none() {
        return Err(invalid(
            "upstream_auth static_header requires static_headers",
        ));
    }

    Ok(NewMcpServer {
        name,
        display_name,
        url,
        transport,
        enabled,
        upstream_auth,
        static_headers_enc,
        oauth_authorization_endpoint,
        oauth_token_endpoint,
        oauth_client_id,
        oauth_client_secret_enc,
        oauth_scopes,
        identity_mode,
        tool_scopes,
    })
}

async fn audit_mcp_server(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    admin: &AdminPrincipal,
    action: &str,
    row: &McpServerRow,
) {
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: action.to_owned(),
        actor_chain: vec![admin.actor()],
        subject: AuditSubject {
            subject_type: AuditActorType::Tenant,
            id: None,
        },
        decision: AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: json!({
            "name": row.name,
            "url": row.url,
            "upstream_auth": row.upstream_auth,
            "identity_mode": row.identity_mode,
            "enabled": row.enabled,
            "secret_set": row.static_headers_enc.is_some(),
            "client_secret_set": row.oauth_client_secret_enc.is_some(),
        }),
    };
    if let Err(err) = state.audit_tenant(tenant, &event).await {
        tracing::warn!(%err, %action, "could not append an MCP server audit event");
    }
}
