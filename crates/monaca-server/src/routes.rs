//! The HTTP surface and its three audiences — `docs/contracts/m0.md` §6.
//!
//! The grouping is not cosmetic: the gateway proxies `/t`, `/.well-known` and `/v1`, and **never**
//! `/internal`. Keeping the three in separate functions makes that boundary readable at the mount
//! point and lets each grow its own middleware without touching the others.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{delete, get, patch, post, put};
use axum::{Json, Router};
use serde::Serialize;

use crate::state::AppState;

/// The OpenAPI document.
///
/// The M0 walk-through is exercised by `scripts/e2e/skeleton.ts`, which speaks the endpoints
/// directly; the `/v1` operations are added to `paths(...)` as their review lands. The drift check
/// in `rust.yml` compares the generated document against `spec/openapi.json`, so the two are
/// always the same document even while it is this small.
#[derive(utoipa::OpenApi)]
#[openapi(
    info(
        title = "Monaca",
        version = env!("CARGO_PKG_VERSION"),
        description = "Identity and access management for the AI-agent era."
    ),
    paths(
        healthz,
        readyz,
        version,
        crate::metrics::scrape,
        crate::management::get_rate_limits,
        crate::api_keys::list_api_keys,
        crate::api_keys::create_api_key,
        crate::api_keys::get_api_key,
        crate::api_keys::rotate_api_key,
        crate::api_keys::revoke_api_key,
        crate::resources::list_resources,
        crate::resources::get_resource,
        crate::resources::update_resource,
        crate::hooks::list_hooks,
        crate::hooks::create_hook,
        crate::hooks::update_hook,
        crate::hooks::delete_hook,
        crate::management::update_rate_limits,
        crate::management::get_me,
        crate::management::get_tenant,
        crate::management::update_tenant,
        crate::domains::list_domains,
        crate::domains::create_domain,
        crate::domains::get_domain,
        crate::domains::verify_domain,
        crate::domains::activate_domain,
        crate::domains::revoke_domain,
        crate::domains::renew_domain,
        crate::domains::recheck_domain,
        crate::management::list_accounts,
        crate::management::create_account,
        // R3-05 bulk import/export. Registered here because an `#[utoipa::path]` attribute alone
        // is inert - the same reason the groups lines exist.
        crate::account_bulk::import_accounts,
        crate::account_bulk::get_import_job,
        crate::account_bulk::export_accounts,
        crate::management::get_account,
        crate::management::update_account,
        crate::management::list_roles,
        crate::management::create_role,
        crate::management::update_role,
        crate::management::list_account_sessions,
        crate::management::revoke_account_session,
        crate::management::revoke_account_sessions,
        crate::clients::list_clients,
        crate::clients::create_client,
        crate::clients::get_client,
        crate::clients::update_client,
        crate::clients::rotate_client_secret,
        crate::orgs::list_orgs,
        crate::orgs::create_org,
        crate::orgs::get_org,
        // Groups (R3-03). Registering the handler here is what actually contributes to the generated
        // document — an `#[utoipa::path]` annotation alone is inert, which is why the coverage floor
        // kept failing until these lines existed.
        crate::groups::list_groups,
        crate::groups::create_group,
        crate::groups::delete_group,
        crate::groups::list_members,
        crate::groups::add_member,
        crate::groups::remove_member,
        crate::groups::bind_role,
        crate::groups::unbind_role,
        // SCIM discovery (R3-01). Registered in the document so the drift check can see them.
        crate::scim::get_service_provider_config,
        crate::scim::get_resource_types,
        crate::scim::get_schemas,
        crate::scim::create_user,
        crate::scim::list_users,
        crate::scim::put_user,
        crate::scim::patch_user,
        crate::scim::delete_user,
        crate::scim::list_scim_groups,
        crate::scim::create_scim_group,
        crate::scim::put_scim_group,
        crate::scim::delete_scim_group,
        // External MCP registry (R3). The data plane and the Token Vault are `SURFACE`-only: their
        // bodies are JSON-RPC passthrough and browser redirects, which have no schema to derive.
        crate::mcp_servers::list_mcp_servers,
        crate::mcp_servers::create_mcp_server,
        crate::mcp_servers::get_mcp_server,
        crate::mcp_servers::update_mcp_server,
        crate::mcp_servers::delete_mcp_server,
        // Custom account fields (R3-04). Registering the handlers here is what puts them in the
        // generated document, and therefore in the R8-09 coverage measurement.
        crate::custom_fields::list_definitions,
        crate::custom_fields::create_definition,
        crate::custom_fields::update_definition,
        crate::custom_fields::delete_definition,
        crate::custom_fields::get_account_values,
        crate::custom_fields::put_account_values,
        crate::custom_fields::get_self_values,
        crate::orgs::update_org,
        crate::social::list_connectors,
        crate::social::create_connector,
        crate::social::update_connector,
        crate::management::list_signing_keys,
        crate::management::rotate_signing_key,
        crate::management::retire_signing_key,
        crate::management::delete_signing_key,
        // LDAP/AD connector (R3-02, ADR-0008). Annotated handlers, so the document derives them.
        crate::ldap::list_ldap_connectors,
        crate::ldap::create_ldap_connector,
        crate::ldap::get_ldap_connector,
        crate::ldap::update_ldap_connector,
        crate::ldap::delete_ldap_connector,
        crate::ldap::ldap_sign_in
    ),
    components(schemas(
        crate::management::RateLimitItem,
        crate::management::RateLimitsPatch,
        crate::management::RateLimitDefaultView,
        crate::management::RateLimitView,
        crate::management::IpLimitView,
        crate::management::RateLimitStatusView,
        crate::management::RateLimitsDocument,
        crate::management::CreateAccountBody,
        crate::management::UpdateAccountBody,
        crate::management::CreateRoleBody,
        crate::management::UpdateRoleBody,
        crate::management::MeRoleView,
        crate::management::MeOrgView,
        crate::management::MeView,
        crate::mcp_servers::McpServerView,
        crate::mcp_servers::McpServerList,
        crate::management::TenantView,
        crate::management::UpdateTenantBody,
        crate::domains::TenantDomainView,
        crate::domains::TenantDomainList,
        crate::domains::CreateTenantDomainBody,
        crate::clients::CreateClientBody,
        crate::clients::UpdateClientBody,
        crate::orgs::CreateOrgBody,
        crate::orgs::UpdateOrgBody,
        crate::social::CreateConnectorBody,
        crate::social::UpdateConnectorBody,
        crate::schemas::AccountView,
        crate::schemas::AccountDetailView,
        crate::schemas::AccountList,
        crate::schemas::RoleRef,
        crate::schemas::ClientView,
        crate::schemas::CreatedClientView,
        crate::schemas::ClientList,
        crate::schemas::ClientSecretView,
        crate::schemas::OrgView,
        crate::schemas::OrgList,
        crate::schemas::RoleView,
        crate::schemas::RoleList,
        crate::schemas::ConnectorView,
        crate::schemas::ConnectorList,
        crate::schemas::SessionView,
        crate::schemas::SessionList,
        crate::schemas::RevokedSessionsView,
        crate::schemas::SigningKeyView,
        crate::schemas::SigningKeyList,
        crate::schemas::RotateSigningKeyBody,
        crate::schemas::RotatedSigningKeyView,
        crate::schemas::ApiKeyView,
        crate::schemas::ApiKeyList,
        crate::schemas::CreatedApiKeyView,
        crate::schemas::RotatedApiKeyView,
        crate::api_keys::CreateApiKeyBody,
        crate::schemas::ResourceView,
        crate::schemas::ResourceList,
        crate::resources::CreateResourceBody,
        crate::resources::UpdateResourceBody,
        crate::hooks::CreateHookBody,
        crate::hooks::UpdateHookBody,
        crate::custom_fields::DefinitionView,
        crate::custom_fields::DefinitionList,
        crate::custom_fields::AccountFieldView,
        crate::custom_fields::AccountFieldList,
        crate::custom_fields::SelfFieldView,
        crate::custom_fields::SelfFieldList,
        crate::custom_fields::CreateDefinitionBody,
        crate::custom_fields::UpdateDefinitionBody,
        crate::custom_fields::SetValuesBody,
        crate::custom_fields::FieldError,
        ReadyResponse
    ))
)]
pub struct ApiDoc;

/// Build the application router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .merge(health_routes())
        .merge(protocol_routes())
        .merge(account_routes())
        .merge(management_routes())
        .merge(internal_routes(state.config.production))
        .with_state(state.clone())
        // The custom-host gate wraps CORS and every handler: an archived/suspended tenant must
        // get the same fixed 404 as an unknown host, not the path handler's tenant error.
        // R2-04: the resolved client address is stamped before any handler, so a handler that
        // only sees headers can still ask about it.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::client_ip::stamp,
        ))
        // RFC 8705: the certificate fingerprint is a header here because the TLS handshake happens
        // at the terminator. A header is only worth what its writer is worth, so it is dropped
        // unless the socket peer is a configured proxy — before any handler can read it.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::client_ip::strip_untrusted_cert_header,
        ))
        // Only the protocol paths it recognizes are touched; see `cors` for the tenant gate.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::cors::tenant_cors,
        ))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            crate::domains::custom_host_gate,
        ))
        // Count expensive unauthenticated endpoints before host routing, CORS and handler work.
        // These include management/readiness requests and external identity-provider callbacks.
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            unauthenticated_perimeter,
        ))
        // Outermost: every response, including a CORS preflight or an error page, is counted.
        .layer(axum::middleware::from_fn_with_state(
            state,
            crate::metrics::middleware,
        ))
}

/// Apply the unauthenticated IP gate to routes whose handlers do expensive work before auth.
async fn unauthenticated_perimeter(
    State(state): State<Arc<AppState>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let endpoint = unauthenticated_endpoint(request.uri().path());
    if let Some(endpoint) = endpoint {
        let ip = crate::client_ip::request_client_ip(&request, &state.config.trusted_proxies);
        if let Err(error) = state.enforce_ip_rate_limit(ip, endpoint).await {
            return error.into_response();
        }
    }
    next.run(request).await
}

fn unauthenticated_endpoint(path: &str) -> Option<&'static str> {
    let endpoint = match path {
        "/readyz" => Some("readyz"),
        "/v1" => Some("v1"),
        path if path.starts_with("/v1/") => Some("v1"),
        _ => {
            let Some(path) = path.strip_prefix("/t/") else {
                return None;
            };
            let mut segments = path.split('/');
            match (
                segments.next(),
                segments.next(),
                segments.next(),
                segments.next(),
                segments.next(),
            ) {
                (Some(_), Some("connectors"), Some(_), Some("authorize"), None) => {
                    Some("social_authorize")
                }
                (Some(_), Some("connectors"), Some(_), Some("callback"), None) => {
                    Some("social_callback")
                }
                (Some(_), Some("sso"), Some(_), Some("authorize"), None) => {
                    Some("sso_authorize")
                }
                (Some(_), Some("sso"), Some(_), Some("callback"), None) => {
                    Some("sso_callback")
                }
                (Some(_), Some("sso"), Some(_), Some("acs"), None) => Some("saml_acs"),
                (Some(_), Some("sso"), Some(_), Some("slo"), None) => Some("saml_slo"),
                (Some(_), Some("sso"), Some(_), Some("logout"), None) => Some("saml_logout"),
                _ => None,
            }
        }
    };
    endpoint
}

/// The generated OpenAPI document.
pub fn openapi_document() -> utoipa::openapi::OpenApi {
    <ApiDoc as utoipa::OpenApi>::openapi()
}

/// The complete route surface, with the methods each path accepts.
///
/// The typed slice (`healthz`, `version`, `metrics`, `/v1/rate-limits`) is annotated on the
/// handlers and carries schemas. The rest is registered here with a summary. Every mounted path
/// and method outside `/internal/*` appears here; `/internal/*` is excluded because the gateway
/// never proxies it. Response schemas are filled in incrementally, but the path/method set is not
/// a gap.
const SURFACE: &[(&str, &[&str], &str)] = &[
    (
        "/t/{tenant}/.well-known/openid-configuration",
        &["get"],
        "Tenant discovery",
    ),
    (
        "/t/{tenant}/oauth2/register",
        &["post"],
        "Dynamic client registration",
    ),
    (
        "/t/{tenant}/oauth2/device_authorization",
        &["post"],
        "Device authorization",
    ),
    (
        "/t/{tenant}/device/verify",
        &["post"],
        "Device authorization approval",
    ),
    (
        "/t/{tenant}/oauth2/device/verify",
        &["post"],
        "Device authorization approval (protocol alias)",
    ),
    (
        "/.well-known/oauth-authorization-server/t/{tenant}",
        &["get"],
        "Tenant discovery (RFC 8414 path)",
    ),
    ("/t/{tenant}/.well-known/jwks.json", &["get"], "Tenant JWKS"),
    (
        "/t/{tenant}/oauth2/authorize",
        &["get"],
        "Authorization request",
    ),
    ("/t/{tenant}/oauth2/token", &["post"], "Token endpoint"),
    ("/t/{tenant}/oauth2/userinfo", &["get", "post"], "UserInfo"),
    (
        "/t/{tenant}/oauth2/introspect",
        &["post"],
        "Token introspection",
    ),
    ("/t/{tenant}/oauth2/revoke", &["post"], "Token revocation"),
    (
        "/t/{tenant}/oauth2/par",
        &["post"],
        "Pushed authorization request",
    ),
    (
        "/t/{tenant}/oauth2/end-session",
        &["get", "post"],
        "End a session",
    ),
    (
        "/t/{tenant}/interaction/{iid}",
        &["get"],
        "Interaction details",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in",
        &["post"],
        "Password sign-in",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-up",
        &["post"],
        "Sign-up",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-up/verify",
        &["post"],
        "Verify a sign-up code",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/code",
        &["post"],
        "Sign-in by email code",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/code/verify",
        &["post"],
        "Verify a sign-in code",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/phone",
        &["post"],
        "Sign-in by SMS code to a phone identifier",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/phone/verify",
        &["post"],
        "Verify a phone sign-in code",
    ),
    (
        "/t/{tenant}/account/phone/verify",
        &["post"],
        "Bind a verified phone number to the signed-in account",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/link",
        &["post"],
        "Sign-in by emailed link",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/link/verify",
        &["get"],
        "Redeem a sign-in link",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/passkey/options",
        &["post"],
        "Passkey sign-in options",
    ),
    (
        "/t/{tenant}/interaction/{iid}/sign-in/passkey",
        &["post"],
        "Passkey sign-in",
    ),
    (
        "/t/{tenant}/interaction/{iid}/mfa/passkey/options",
        &["post"],
        "Passkey second-factor options",
    ),
    (
        "/t/{tenant}/interaction/{iid}/mfa/passkey",
        &["post"],
        "Passkey second factor",
    ),
    (
        "/t/{tenant}/interaction/{iid}/password/forgot",
        &["post"],
        "Request a password reset",
    ),
    (
        "/t/{tenant}/interaction/{iid}/password/reset",
        &["post"],
        "Reset a password",
    ),
    (
        "/t/{tenant}/interaction/{iid}/change-password",
        &["post"],
        "Change a password a paused sign-in requires",
    ),
    (
        "/t/{tenant}/interaction/{iid}/mfa/verify",
        &["post"],
        "Verify a second factor",
    ),
    (
        "/t/{tenant}/interaction/{iid}/mfa/enroll",
        &["post"],
        "Begin second-factor enrollment",
    ),
    (
        "/t/{tenant}/interaction/{iid}/mfa/enroll/verify",
        &["post"],
        "Finish second-factor enrollment",
    ),
    (
        "/t/{tenant}/interaction/{iid}/consent",
        &["post"],
        "Consent",
    ),
    (
        "/t/{tenant}/interaction/{iid}/abort",
        &["post"],
        "Abort an interaction",
    ),
    (
        "/t/{tenant}/connectors",
        &["get"],
        "Public social connectors",
    ),
    (
        "/t/{tenant}/sign-in-experience",
        &["get"],
        "Public sign-in experience",
    ),
    ("/t/{tenant}/sign-in-copy", &["get"], "Public sign-in copy"),
    (
        "/t/{tenant}/connectors/{connector}/authorize",
        &["get"],
        "Start a social sign-in",
    ),
    (
        "/t/{tenant}/connectors/{connector}/callback",
        &["get"],
        "Social provider callback",
    ),
    (
        "/t/{tenant}/social/link/{token}",
        &["get"],
        "Pending social link",
    ),
    (
        "/t/{tenant}/social/link/{token}/confirm",
        &["post"],
        "Confirm a social link",
    ),
    (
        "/t/{tenant}/sso-connectors",
        &["get"],
        "Public SSO connectors",
    ),
    (
        "/t/{tenant}/sso/{connector}/authorize",
        &["get"],
        "Start an SSO sign-in",
    ),
    (
        "/t/{tenant}/sso/{connector}/callback",
        &["get"],
        "SSO provider callback",
    ),
    (
        "/t/{tenant}/sso/{connector}/acs",
        &["post"],
        "SAML assertion consumer service",
    ),
    (
        "/t/{tenant}/sso/{connector}/metadata",
        &["get"],
        "SAML SP metadata",
    ),
    (
        "/t/{tenant}/sso/{connector}/slo",
        &["get", "post"],
        "SAML single logout service",
    ),
    (
        "/t/{tenant}/sso/{connector}/logout",
        &["get"],
        "Start a SAML single logout",
    ),
    (
        "/t/{tenant}/account",
        &["get", "patch"],
        "Signed-in account",
    ),
    (
        "/t/{tenant}/account/export",
        &["get"],
        "Export the signed-in account's own data",
    ),
    (
        "/t/{tenant}/account/agent-grants",
        &["get", "post"],
        "Agent grants the signed-in account delegated",
    ),
    (
        "/t/{tenant}/account/agent-grants/{grant}",
        &["delete"],
        "Withdraw an agent grant",
    ),
    (
        "/v1/orgs/{org}/groups",
        &["get", "post"],
        "Organisation groups",
    ),
    (
        "/v1/orgs/{org}/groups/{group}",
        &["delete"],
        "Delete an organisation group",
    ),
    (
        "/v1/orgs/{org}/groups/{group}/members",
        &["get"],
        "Group members",
    ),
    (
        "/v1/orgs/{org}/groups/{group}/members/{account}",
        &["put", "delete"],
        "Add or remove a group member",
    ),
    (
        "/v1/orgs/{org}/groups/{group}/roles/{role}",
        &["put", "delete"],
        "Bind or unbind a group role",
    ),
    (
        "/t/{tenant}/scim/v2/ServiceProviderConfig",
        &["get"],
        "SCIM service provider configuration",
    ),
    (
        "/t/{tenant}/scim/v2/ResourceTypes",
        &["get"],
        "SCIM resource types",
    ),
    ("/t/{tenant}/scim/v2/Schemas", &["get"], "SCIM schemas"),
    (
        "/t/{tenant}/scim/v2/Users",
        &["get", "post"],
        "SCIM users: look up or create",
    ),
    (
        "/t/{tenant}/scim/v2/Users/{id}",
        &["get", "put", "patch", "delete"],
        "SCIM read, replace, update or deactivate a user",
    ),
    (
        "/t/{tenant}/scim/v2/Groups",
        &["get", "post"],
        "SCIM groups of the key's organisation",
    ),
    (
        "/t/{tenant}/scim/v2/Groups/{id}",
        &["get", "put", "patch", "delete"],
        "SCIM read, replace, patch or delete a group",
    ),
    (
        "/t/{tenant}/oauth2/bc-authorize",
        &["post"],
        "Start a backchannel (CIBA) approval",
    ),
    (
        "/t/{tenant}/account/approvals",
        &["get"],
        "Approvals waiting for the signed-in account",
    ),
    (
        "/t/{tenant}/account/approvals/{id}",
        &["post"],
        "Approve or refuse a backchannel request",
    ),
    (
        "/t/{tenant}/account/email",
        &["post"],
        "Request an email change",
    ),
    (
        "/t/{tenant}/account/email/verify",
        &["post"],
        "Verify an email change",
    ),
    (
        "/t/{tenant}/account/deletion",
        &["post"],
        "Request account deletion",
    ),
    (
        "/t/{tenant}/account/deletion/confirm",
        &["post"],
        "Confirm account deletion",
    ),
    (
        "/t/{tenant}/account/password",
        &["post"],
        "Change the account password",
    ),
    (
        "/t/{tenant}/account/sessions",
        &["get", "delete"],
        "Account sessions",
    ),
    (
        "/t/{tenant}/account/sessions/{session}",
        &["delete"],
        "Revoke one account session",
    ),
    (
        "/t/{tenant}/account/authorized-apps",
        &["get"],
        "Authorized applications",
    ),
    (
        "/t/{tenant}/account/authorized-apps/{client}",
        &["delete"],
        "Withdraw an authorized application",
    ),
    (
        "/t/{tenant}/account/mfa/totp",
        &["post", "delete"],
        "TOTP second factor",
    ),
    (
        "/t/{tenant}/account/mfa/totp/verify",
        &["post"],
        "Verify TOTP enrollment",
    ),
    (
        "/t/{tenant}/account/mfa/devices",
        &["get"],
        "Trusted devices",
    ),
    (
        "/t/{tenant}/account/mfa/devices/{device}",
        &["delete"],
        "Revoke a trusted device",
    ),
    (
        "/t/{tenant}/account/mfa/backup-codes",
        &["get", "post", "delete"],
        "Backup codes",
    ),
    (
        "/t/{tenant}/account/passkeys/options",
        &["post"],
        "Passkey registration options",
    ),
    (
        "/t/{tenant}/account/passkeys",
        &["get", "post"],
        "Registered passkeys",
    ),
    (
        "/t/{tenant}/account/passkeys/{passkey}",
        &["patch", "delete"],
        "One registered passkey",
    ),
    (
        "/t/{tenant}/account/social/{connector}/authorize",
        &["get"],
        "Connect a social provider",
    ),
    (
        "/t/{tenant}/account/social/{connector}",
        &["delete"],
        "Disconnect a social provider",
    ),
    ("/v1/accounts", &["get", "post"], "List and create accounts"),
    (
        "/v1/accounts/import",
        &["post"],
        "Bulk import accounts from CSV or JSON",
    ),
    (
        "/v1/accounts/imports/{job}",
        &["get"],
        "Read a stored account import report",
    ),
    (
        "/v1/accounts/export",
        &["get"],
        "Export every account as one document",
    ),
    ("/v1/api-keys", &["get", "post"], "API keys for automation"),
    (
        "/v1/api-keys/{key}/purge",
        &["post"],
        "Delete an already-revoked API key",
    ),
    (
        "/v1/api-keys/{key}/rotate",
        &["post"],
        "Rotate an API key's secret",
    ),
    (
        "/v1/api-keys/{key}",
        &["get", "delete"],
        "Read or revoke one API key",
    ),
    ("/v1/usage", &["get", "patch"], "Tenant usage and quota"),
    (
        "/v1/accounts/{id}",
        &["get", "patch", "delete"],
        "Read, update or delete an account",
    ),
    (
        "/v1/accounts/{id}/sessions",
        &["get", "delete"],
        "Account sessions",
    ),
    (
        "/v1/accounts/{id}/sessions/{session}",
        &["delete"],
        "Revoke one session",
    ),
    (
        "/v1/accounts/{id}/security",
        &["get"],
        "Account security summary",
    ),
    (
        "/v1/accounts/{id}/password-reset",
        &["post"],
        "Set a temporary password and force a change",
    ),
    ("/v1/mcp-servers", &["get", "post"], "External MCP servers"),
    (
        "/v1/mcp-servers/{name}",
        &["get", "patch", "delete"],
        "One external MCP server",
    ),
    (
        "/t/{tenant}/mcp/{server}",
        &["get", "post", "put", "patch", "delete"],
        "MCP data plane (governed reverse proxy)",
    ),
    (
        "/t/{tenant}/mcp/{server}/{path}",
        &["get", "post", "put", "patch", "delete"],
        "MCP data plane, sub-path",
    ),
    (
        "/t/{tenant}/account/mcp/{server}/authorize",
        &["get"],
        "Connect an upstream MCP credential (Token Vault)",
    ),
    (
        "/t/{tenant}/account/mcp/{server}/callback",
        &["get"],
        "Finish the upstream MCP credential connect",
    ),
    (
        "/t/{tenant}/account/mcp/{server}/disconnect",
        &["post"],
        "Forget the upstream MCP credential",
    ),
    (
        "/v1/accounts/{id}/mfa",
        &["delete"],
        "Remove the second factor",
    ),
    (
        "/v1/accounts/{id}/passkeys/{passkey}",
        &["delete"],
        "Remove a passkey",
    ),
    (
        "/v1/accounts/{id}/roles/{role}",
        &["post", "delete"],
        "Assign or remove a role",
    ),
    (
        "/v1/custom-fields",
        &["get", "post"],
        "List and create custom field definitions",
    ),
    (
        "/v1/custom-fields/{key}",
        &["patch", "delete"],
        "Edit or delete a custom field definition",
    ),
    (
        "/v1/accounts/{id}/custom-fields",
        &["get", "put"],
        "Read or replace an account's custom field values",
    ),
    (
        "/t/{tenant}/account/custom-fields",
        &["get"],
        "The signed-in account's custom field values",
    ),
    (
        "/v1/ldap-connectors",
        &["get", "post"],
        "List and create LDAP/AD connectors",
    ),
    (
        "/v1/ldap-connectors/{connector}",
        &["get", "patch", "delete"],
        "Read, edit or delete an LDAP/AD connector",
    ),
    (
        "/t/{tenant}/interaction/{iid}/ldap/{connector}",
        &["post"],
        "Sign in through an LDAP/AD connector",
    ),
    (
        "/v1/orgs",
        &["get", "post"],
        "List and create organizations",
    ),
    (
        "/v1/orgs/{org}",
        &["get", "patch"],
        "Read and update an organization",
    ),
    (
        "/v1/orgs/{org}/members",
        &["get", "post"],
        "Organization members",
    ),
    (
        "/v1/orgs/{org}/members/{account}",
        &["patch", "delete"],
        "One member",
    ),
    (
        "/v1/orgs/{org}/email-domains",
        &["get", "post"],
        "Email domains",
    ),
    (
        "/v1/orgs/{org}/email-domains/{domain}",
        &["delete"],
        "Remove an email domain",
    ),
    (
        "/v1/orgs/{org}/invitations",
        &["get", "post"],
        "Invitations",
    ),
    (
        "/v1/orgs/{org}/invitations/{invitation}",
        &["delete"],
        "Revoke an invitation",
    ),
    (
        "/t/{tenant}/invitations/{token}/accept",
        &["post"],
        "Accept an invitation",
    ),
    (
        "/v1/orgs/{org}/roles",
        &["get", "post"],
        "Organization roles",
    ),
    (
        "/v1/orgs/{org}/roles/{role}",
        &["patch", "delete"],
        "One organization role",
    ),
    (
        "/v1/orgs/{org}/members/{account}/roles",
        &["get", "post"],
        "Member role assignments",
    ),
    (
        "/v1/orgs/{org}/members/{account}/roles/{role}",
        &["delete"],
        "Remove a member role",
    ),
    ("/v1/orgs/{org}/agents", &["get", "post"], "Agents"),
    (
        "/v1/orgs/{org}/agents/{agent}",
        &["get", "patch"],
        "One agent with its keys, and the switch that pauses it",
    ),
    (
        "/v1/orgs/{org}/agents/{agent}/keys",
        &["post"],
        "Register an agent key",
    ),
    (
        "/v1/orgs/{org}/agents/{agent}/keys/{key}",
        &["delete"],
        "Revoke an agent key",
    ),
    ("/v1/orgs/{org}/grants", &["get", "post"], "Grants"),
    (
        "/v1/orgs/{org}/grants/{grant}",
        &["delete"],
        "Revoke a grant",
    ),
    (
        "/v1/delivery/queue",
        &["get"],
        "Delivery queue counts and stuck messages",
    ),
    ("/v1/audit", &["get"], "Tenant audit events"),
    (
        "/v1/audit/verify",
        &["get"],
        "Verify the tenant audit chain",
    ),
    (
        "/v1/audit/export",
        &["get"],
        "Export the tenant audit chain as NDJSON",
    ),
    ("/v1/orgs/{org}/audit", &["get"], "Audit events"),
    (
        "/v1/orgs/{org}/audit/verify",
        &["get"],
        "Verify an audit chain",
    ),
    (
        "/v1/orgs/{org}/audit/export",
        &["get"],
        "Export one org audit chain as NDJSON",
    ),
    ("/v1/connectors", &["get", "post"], "Social connectors"),
    (
        "/v1/connectors/{connector}",
        &["patch", "delete"],
        "One social connector",
    ),
    ("/v1/sso-connectors", &["get", "post"], "SSO connectors"),
    (
        "/v1/sso-connectors/{connector}",
        &["delete"],
        "One SSO connector",
    ),
    ("/v1/saml-connectors", &["get", "post"], "SAML connectors"),
    (
        "/v1/saml-connectors/{connector}",
        &["delete"],
        "One SAML connector",
    ),
    ("/v1/clients", &["get", "post"], "OAuth clients"),
    (
        "/v1/clients/{client}",
        &["get", "patch", "delete"],
        "One OAuth client",
    ),
    (
        "/v1/clients/{client}/access-rules",
        &["get", "put"],
        "An application's access rules",
    ),
    (
        "/v1/clients/{client}/secret",
        &["post"],
        "Rotate a client secret",
    ),
    (
        "/v1/sign-in-experience",
        &["get", "patch"],
        "Sign-in policy",
    ),
    ("/v1/sign-in-copy", &["get", "patch"], "Sign-in copy"),
    ("/v1/email-templates", &["get"], "Email templates"),
    (
        "/v1/email-templates/{purpose}",
        &["patch", "delete"],
        "One email template",
    ),
    (
        "/v1/email-connector",
        &["get", "patch", "delete"],
        "Delivery connector",
    ),
    (
        "/v1/sms-connector",
        &["get", "patch", "delete"],
        "SMS connector",
    ),
    ("/v1/message-templates", &["get"], "Message templates"),
    (
        "/v1/message-templates/{purpose}/{locale}",
        &["patch", "delete"],
        "One message template",
    ),
    (
        "/v1/message-templates/{purpose}/{locale}/restore",
        &["post"],
        "Restore a built-in message template",
    ),
    (
        "/t/{tenant}/verification/sms",
        &["post"],
        "Send an SMS verification code",
    ),
    (
        "/t/{tenant}/verification/sms/verify",
        &["post"],
        "Verify an SMS code",
    ),
    ("/v1/resources", &["get", "post"], "API resources"),
    (
        "/v1/resources/{resource}",
        &["get", "patch", "delete"],
        "One API resource",
    ),
    ("/v1/me", &["get"], "The signed-in account"),
    ("/v1/tenant", &["get", "patch"], "Tenant lifecycle"),
    (
        "/v1/tenant-domains",
        &["get", "post"],
        "Custom tenant hostnames",
    ),
    (
        "/v1/tenant-domains/{host}",
        &["get", "delete"],
        "One custom hostname",
    ),
    (
        "/v1/tenant-domains/{host}/verify",
        &["post"],
        "Verify a custom hostname",
    ),
    (
        "/v1/tenant-domains/{host}/activate",
        &["post"],
        "Activate a custom hostname",
    ),
    (
        "/v1/tenant-domains/{host}/revoke",
        &["post"],
        "Revoke a custom hostname",
    ),
    (
        "/v1/tenant-domains/{host}/renew",
        &["post"],
        "Re-claim a revoked custom hostname",
    ),
    (
        "/v1/tenant-domains/{host}/recheck",
        &["post"],
        "Re-check a custom hostname",
    ),
    ("/v1/roles", &["get", "post"], "Tenant roles"),
    ("/v1/roles/{role}", &["patch", "delete"], "One tenant role"),
    ("/v1/webhooks", &["get", "post"], "Webhooks"),
    (
        "/v1/accounts/{account}/merge",
        &["post"],
        "Absorb one account into another",
    ),
    (
        "/v1/instance-policies",
        &["put"],
        "Register one instance policy",
    ),
    (
        "/v1/instance-policies/{resource_type}/{action}",
        &["delete"],
        "Remove one instance policy",
    ),
    (
        "/v1/authorize/instance",
        &["post"],
        "Decide one instance-level question",
    ),
    (
        "/v1/orgs/{org}/agents/delegation-graph",
        &["get"],
        "The organization's delegation graph",
    ),
    (
        "/v1/orgs/{org}/audit/checkpoints",
        &["post"],
        "Cut a signed audit checkpoint",
    ),
    (
        "/v1/saml/sp-key",
        &["get", "put"],
        "Read or register the SP signing key",
    ),
    (
        "/v1/workload-trust",
        &["get", "post"],
        "Workload identity trust relationships (R4-06)",
    ),
    (
        "/v1/workload-trust/{id}",
        &["delete"],
        "Revoke a workload identity trust relationship",
    ),
    ("/v1/hooks", &["get", "post"], "Synchronous hooks"),
    (
        "/v1/hooks/{hook}",
        &["patch", "delete"],
        "One synchronous hook",
    ),
    (
        "/v1/webhooks/{webhook}",
        &["patch", "delete"],
        "One webhook",
    ),
    (
        "/v1/webhooks/{webhook}/secret",
        &["post"],
        "Rotate a webhook secret",
    ),
    (
        "/v1/webhooks/{webhook}/deliveries",
        &["get"],
        "Webhook deliveries",
    ),
    (
        "/v1/webhooks/{webhook}/dead-letters",
        &["get"],
        "Webhook dead letters awaiting replay",
    ),
    (
        "/v1/webhooks/{webhook}/deliveries/{delivery}/replay",
        &["post"],
        "Replay one webhook dead letter",
    ),
    ("/v1/signing-keys", &["get"], "List tenant signing keys"),
    (
        "/v1/signing-keys/rotate",
        &["post"],
        "Rotate the tenant ES256 signing key",
    ),
    (
        "/v1/signing-keys/{key}/retire",
        &["post"],
        "Retire a non-active signing key",
    ),
    (
        "/v1/signing-keys/{key}",
        &["delete"],
        "Retire a non-active signing key",
    ),
];

/// The generated document plus the path overlay above, as JSON.
pub fn openapi_value() -> serde_json::Value {
    let mut value = serde_json::to_value(openapi_document())
        .expect("the generated OpenAPI document serializes");
    let paths = value["paths"]
        .as_object_mut()
        .expect("the generated document has a paths object");
    for (path, methods, summary) in SURFACE {
        let item = paths
            .entry((*path).to_owned())
            .or_insert_with(|| serde_json::json!({}));
        for method in *methods {
            if item.get(*method).is_some() {
                continue;
            }
            item[*method] = serde_json::json!({
                "summary": summary,
                "responses": {
                    "200": { "description": "See docs/contracts/m0.md for the body." }
                }
            });
        }
    }
    apply_contract_surface(&mut value);
    value
}

/// The schemes the document declares. Every operation names one of these, or `[]` where the
/// protocol authenticates the caller inside the request (the token, PAR, device and authorize
/// endpoints), so a generated client never has to guess how to authenticate.
///
/// A function rather than a `const`: `serde_json::json!` allocates, so the values cannot be built
/// in a constant context.
fn schemes_value() -> serde_json::Value {
    serde_json::json!({
        "adminBearer": {
            "type": "http",
            "scheme": "bearer",
            "description": "A management API key (`monaca_sk_…`), sent as `Authorization: Bearer`.",
        },
        "ssoSession": {
            "type": "apiKey",
            "in": "cookie",
            "name": "monaca_session",
            "description": "The end user's SSO session cookie, issued by the sign-in interaction.",
        },
        "accessToken": {
            "type": "http",
            "scheme": "bearer",
            "bearerFormat": "JWT",
            "description": "A tenant access token (`at+jwt`). DPoP-bound tokens present `DPoP` instead.",
        },
        "clientCredentials": {
            "type": "http",
            "scheme": "basic",
            "description": "The client's `client_id` and secret, or its `private_key_jwt` assertion — both are carried in the request body per RFC 6749 §2.3.1, so this entry documents rather than decorates.",
        },
    })
}

/// Operations that answer with a schema from `components.schemas`.
///
/// The overlay's placeholder response carries no body. These entries are the operations whose body
/// the contract actually shapes, so a generator can type the result instead of falling back to
/// `unknown`. Every name here must resolve — `every_response_schema_reference_resolves` says so.
const RESPONSE_SCHEMAS: &[(&str, &str, &str)] = &[
    ("/v1/sign-in-experience", "patch", "SignInExperienceView"),
    (
        "/v1/clients/{client}/access-rules",
        "get",
        "ClientAccessRuleList",
    ),
    (
        "/v1/clients/{client}/access-rules",
        "put",
        "ClientAccessRuleList",
    ),
    ("/v1/mcp-servers", "get", "McpServerList"),
    ("/v1/mcp-servers", "post", "McpServerView"),
    ("/v1/mcp-servers/{name}", "get", "McpServerView"),
    ("/v1/mcp-servers/{name}", "patch", "McpServerView"),
    (
        "/t/{tenant}/account/mcp/{server}/callback",
        "get",
        "McpTokenView",
    ),
    ("/t/{tenant}/scim/v2/Users/{id}", "get", "ScimUser"),
    ("/t/{tenant}/scim/v2/Users/{id}", "put", "ScimUser"),
    ("/t/{tenant}/scim/v2/Groups/{id}", "get", "ScimGroup"),
    ("/t/{tenant}/scim/v2/Groups/{id}", "put", "ScimGroup"),
];

/// Which scheme an operation uses. The path prefixes are the deployment's own shape: `/v1` is the
/// management API, `/t/{tenant}/scim` is SCIM with a management credential, `/t/{tenant}/mcp` is the
/// data plane, `/t/{tenant}/account` is the end user's own session.
fn operation_security(path: &str) -> serde_json::Value {
    if path.starts_with("/v1/") {
        return serde_json::json!([{ "adminBearer": [] }]);
    }
    if path.contains("/scim/v2/") {
        return serde_json::json!([{ "adminBearer": [] }]);
    }
    if path.contains("/mcp/") {
        return serde_json::json!([{ "accessToken": [] }]);
    }
    if path.contains("/account/") {
        return serde_json::json!([{ "ssoSession": [] }]);
    }
    // Discovery, JWKS, authorize, token, PAR, device, introspect, revoke: each authenticates the
    // caller inside the request, and several must stay unauthenticated.
    serde_json::json!([])
}

/// Add what the derive cannot know: the server list, the schemes, per-operation security, the
/// inline schemas, and the response bodies the overlay documents by name.
fn apply_contract_surface(value: &mut serde_json::Value) {
    value["servers"] = serde_json::json!([{
        "url": "http://localhost:8080",
        "description": "Replace with `MONACA_PUBLIC_BASE_URL`. Every URL in a token or a discovery document is built from that setting, never from the request host.",
    }]);

    let components = value["components"]
        .as_object_mut()
        .expect("the generated document has components");
    let schemes = schemes_value();
    components.insert("securitySchemes".to_owned(), schemes);
    let inline = crate::openapi::inline_schemas();
    // `Map` has no `IndexMut`, so the entry API is what reaches the nested object.
    let schemas = components
        .entry("schemas".to_owned())
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
        .as_object_mut()
        .expect("the generated document has components.schemas");
    for (name, schema) in inline {
        schemas.insert(name, schema);
    }

    let Some(paths) = value["paths"].as_object_mut() else {
        return;
    };
    for (path, operations) in paths.iter_mut() {
        let Some(operations) = operations.as_object_mut() else {
            continue;
        };
        for (method, operation) in operations.iter_mut() {
            if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                continue;
            }
            operation["security"] = operation_security(path);
        }
    }

    for (path, method, schema) in RESPONSE_SCHEMAS {
        let Some(operation) = paths.get_mut(*path).and_then(|item| item.get_mut(*method)) else {
            continue;
        };
        let responses = operation["responses"]
            .as_object_mut()
            .expect("a documented operation has responses");
        let entry = responses
            .entry("200".to_owned())
            .or_insert_with(|| serde_json::json!({ "description": "OK" }));
        entry["content"] = serde_json::json!({
            "application/json": {
                "schema": { "$ref": format!("#/components/schemas/{schema}") }
            }
        });
    }
}

/// `/healthz`, `/readyz`, `/version` and the Prometheus scrape endpoint — §6.4.
pub fn health_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .route("/version", get(version))
        .route("/metrics", get(crate::metrics::scrape))
}

/// The protocol endpoints — §6.1.
pub fn protocol_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/t/{tenant}/.well-known/openid-configuration",
            get(crate::protocol::discovery),
        )
        .route(
            "/.well-known/oauth-authorization-server/t/{tenant}",
            get(crate::protocol::discovery),
        )
        .route(
            "/t/{tenant}/.well-known/jwks.json",
            get(crate::protocol::jwks),
        )
        .route(
            "/t/{tenant}/oauth2/authorize",
            get(crate::protocol::authorize),
        )
        .route("/t/{tenant}/oauth2/register", post(crate::dcr::register))
        .route(
            "/t/{tenant}/oauth2/device_authorization",
            post(crate::device::device_authorization),
        )
        .route(
            "/t/{tenant}/device/verify",
            post(crate::device::device_verify),
        )
        .route(
            "/t/{tenant}/oauth2/device/verify",
            post(crate::device::device_verify),
        )
        .route("/t/{tenant}/oauth2/token", post(crate::protocol::token))
        .route(
            "/t/{tenant}/oauth2/userinfo",
            get(crate::oauth::userinfo).post(crate::oauth::userinfo),
        )
        .route(
            "/t/{tenant}/oauth2/introspect",
            post(crate::oauth::introspect),
        )
        .route("/t/{tenant}/oauth2/revoke", post(crate::oauth::revoke))
        .route("/t/{tenant}/oauth2/par", post(crate::oauth::par))
        .route(
            "/t/{tenant}/oauth2/end-session",
            get(crate::protocol::end_session).post(crate::protocol::end_session_post),
        )
        .route(
            "/t/{tenant}/verification/sms",
            post(crate::sms::request_code),
        )
        .route(
            "/t/{tenant}/verification/sms/verify",
            post(crate::sms::verify_code),
        )
        .route(
            "/t/{tenant}/interaction/{iid}",
            get(crate::protocol::interaction_details),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in",
            post(crate::protocol::sign_in),
        )
        // R3-02. A distinct path from `/sign-in` on purpose: an LDAP attempt is bound to one
        // connector, and the connector is part of the URL the sign-in page was rendered with.
        .route(
            "/t/{tenant}/interaction/{iid}/ldap/{connector}",
            post(crate::ldap::ldap_sign_in),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-up",
            post(crate::protocol::sign_up),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-up/verify",
            post(crate::protocol::sign_up_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/code",
            post(crate::protocol::sign_in_code),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/code/verify",
            post(crate::protocol::sign_in_code_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/phone",
            post(crate::phone::request_sign_in_code),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/phone/verify",
            post(crate::phone::verify_sign_in_code),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/link",
            post(crate::protocol::sign_in_link),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/link/verify",
            get(crate::protocol::sign_in_link_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/passkey/options",
            post(crate::protocol::passkey_sign_in_options),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/sign-in/passkey",
            post(crate::protocol::passkey_sign_in_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/mfa/passkey/options",
            post(crate::protocol::mfa_passkey_options),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/mfa/passkey",
            post(crate::protocol::mfa_passkey_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/password/forgot",
            post(crate::protocol::password_forgot),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/password/reset",
            post(crate::protocol::password_reset),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/change-password",
            post(crate::protocol::interaction_change_password),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/mfa/verify",
            post(crate::protocol::mfa_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/mfa/enroll",
            post(crate::protocol::mfa_enroll_start),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/mfa/enroll/verify",
            post(crate::protocol::mfa_enroll_verify),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/consent",
            post(crate::protocol::consent),
        )
        .route(
            "/t/{tenant}/interaction/{iid}/abort",
            post(crate::protocol::abort),
        )
        .route(
            "/t/{tenant}/connectors",
            get(crate::social::list_public_connectors),
        )
        .route(
            "/t/{tenant}/sign-in-experience",
            get(crate::protocol::sign_in_experience),
        )
        .route("/t/{tenant}/sign-in-copy", get(crate::copy::sign_in_copy))
        .route(
            "/t/{tenant}/connectors/{connector}/authorize",
            get(crate::social::connector_authorize),
        )
        .route(
            "/t/{tenant}/connectors/{connector}/callback",
            get(crate::social::connector_callback),
        )
        .route(
            "/t/{tenant}/social/link/{token}",
            get(crate::social::social_link_details),
        )
        .route(
            "/t/{tenant}/social/link/{token}/confirm",
            post(crate::social::confirm_social_link),
        )
        .route(
            "/t/{tenant}/sso-connectors",
            get(crate::sso::list_public_sso_connectors),
        )
        .route(
            "/t/{tenant}/sso/{connector}/authorize",
            get(crate::sso::sso_authorize),
        )
        .route(
            "/t/{tenant}/sso/{connector}/callback",
            get(crate::sso::sso_callback),
        )
        .route(
            "/t/{tenant}/sso/{connector}/acs",
            post(crate::saml::saml_acs),
        )
        .route(
            "/t/{tenant}/sso/{connector}/metadata",
            get(crate::saml::sp_metadata),
        )
        .route(
            "/t/{tenant}/sso/{connector}/slo",
            get(crate::saml::saml_slo_redirect).post(crate::saml::saml_slo_post),
        )
        .route(
            "/t/{tenant}/sso/{connector}/logout",
            get(crate::saml::saml_logout),
        )
}

/// The signed-in account's own security settings — §6.1 `mfa`.
///
/// These live under `/t/{tenant}` because they are cookie-authenticated browser calls, not `/v1`
/// management calls: only the account itself may enroll or remove its second factor.
pub fn account_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route(
            "/t/{tenant}/account",
            get(crate::account::get_account).patch(crate::account::update_account),
        )
        .route(
            "/t/{tenant}/invitations/{token}/accept",
            post(crate::orgs::accept_invitation),
        )
        .route(
            "/t/{tenant}/account/export",
            get(crate::account::export_account_data),
        )
        .route(
            "/t/{tenant}/account/custom-fields",
            get(crate::custom_fields::get_self_values),
        )
        .route(
            "/t/{tenant}/account/agent-grants",
            get(crate::agent_grants::list_account_agent_grants)
                .post(crate::agent_grants::approve_agent_grant),
        )
        .route(
            "/t/{tenant}/account/agent-grants/{grant}",
            delete(crate::agent_grants::withdraw_agent_grant),
        )
        .route(
            "/v1/orgs/{org}/groups",
            get(crate::groups::list_groups).post(crate::groups::create_group),
        )
        .route(
            "/v1/orgs/{org}/groups/{group}",
            delete(crate::groups::delete_group),
        )
        .route(
            "/v1/orgs/{org}/groups/{group}/members",
            get(crate::groups::list_members),
        )
        .route(
            "/v1/orgs/{org}/groups/{group}/members/{account}",
            put(crate::groups::add_member).delete(crate::groups::remove_member),
        )
        .route(
            "/v1/orgs/{org}/groups/{group}/roles/{role}",
            put(crate::groups::bind_role).delete(crate::groups::unbind_role),
        )
        .route(
            "/t/{tenant}/scim/v2/ServiceProviderConfig",
            get(crate::scim::get_service_provider_config),
        )
        .route(
            "/t/{tenant}/scim/v2/ResourceTypes",
            get(crate::scim::get_resource_types),
        )
        .route("/t/{tenant}/scim/v2/Schemas", get(crate::scim::get_schemas))
        .route(
            "/t/{tenant}/scim/v2/Users",
            get(crate::scim::list_users).post(crate::scim::create_user),
        )
        .route(
            "/t/{tenant}/scim/v2/Users/{id}",
            get(crate::scim::get_user)
                .put(crate::scim::put_user)
                .patch(crate::scim::patch_user)
                .delete(crate::scim::delete_user),
        )
        .route(
            "/t/{tenant}/scim/v2/Groups",
            get(crate::scim::list_scim_groups).post(crate::scim::create_scim_group),
        )
        .route(
            "/t/{tenant}/scim/v2/Groups/{id}",
            get(crate::scim::get_scim_group)
                .put(crate::scim::put_scim_group)
                .patch(crate::scim::patch_scim_group)
                .delete(crate::scim::delete_scim_group),
        )
        .route(
            "/t/{tenant}/oauth2/bc-authorize",
            post(crate::ciba::backchannel_authorize),
        )
        .route(
            "/t/{tenant}/account/approvals",
            get(crate::ciba::list_approvals),
        )
        .route(
            "/t/{tenant}/account/approvals/{id}",
            post(crate::ciba::decide_approval),
        )
        .route(
            "/t/{tenant}/account/email",
            post(crate::account::request_email_change),
        )
        .route(
            "/t/{tenant}/account/email/verify",
            post(crate::account::verify_email_change),
        )
        .route(
            "/t/{tenant}/account/phone/verify",
            post(crate::phone::bind_verified_phone),
        )
        // R3: the MCP data plane and the Token Vault. Both live under `/t/{tenant}` so the existing
        // gateway prefix carries them without a new module.
        .route(
            "/t/{tenant}/mcp/{server}",
            axum::routing::any(crate::mcp_proxy::proxy_root),
        )
        .route(
            "/t/{tenant}/mcp/{server}/{*path}",
            axum::routing::any(crate::mcp_proxy::proxy_path),
        )
        .route(
            "/t/{tenant}/account/mcp/{server}/authorize",
            get(crate::mcp_connect::mcp_authorize),
        )
        .route(
            "/t/{tenant}/account/mcp/{server}/callback",
            get(crate::mcp_connect::mcp_callback),
        )
        .route(
            "/t/{tenant}/account/mcp/{server}/disconnect",
            post(crate::mcp_connect::mcp_disconnect),
        )
        .route(
            "/t/{tenant}/account/deletion",
            post(crate::account::request_deletion),
        )
        .route(
            "/t/{tenant}/account/deletion/confirm",
            post(crate::account::confirm_deletion),
        )
        .route(
            "/t/{tenant}/account/password",
            post(crate::account::change_password),
        )
        .route(
            "/t/{tenant}/account/sessions",
            get(crate::account::list_sessions).delete(crate::account::revoke_other_sessions),
        )
        .route(
            "/t/{tenant}/account/sessions/{session}",
            delete(crate::account::revoke_session),
        )
        .route(
            "/t/{tenant}/account/authorized-apps",
            get(crate::account::list_authorized_apps),
        )
        .route(
            "/t/{tenant}/account/authorized-apps/{client}",
            delete(crate::account::revoke_authorized_app),
        )
        .route(
            "/t/{tenant}/account/mfa/totp",
            post(crate::account::begin_totp).delete(crate::account::disable_totp),
        )
        .route(
            "/t/{tenant}/account/mfa/totp/verify",
            post(crate::account::verify_totp_enrollment),
        )
        .route(
            "/t/{tenant}/account/mfa/devices",
            get(crate::account::list_trusted_devices),
        )
        .route(
            "/t/{tenant}/account/mfa/devices/{device}",
            delete(crate::account::revoke_trusted_device),
        )
        .route(
            "/t/{tenant}/account/mfa/backup-codes",
            get(crate::account::list_backup_codes)
                .post(crate::account::create_backup_codes)
                .delete(crate::account::remove_backup_codes),
        )
        .route(
            "/t/{tenant}/account/passkeys/options",
            post(crate::account::begin_passkey_registration),
        )
        .route(
            "/t/{tenant}/account/passkeys",
            get(crate::account::list_passkeys).post(crate::account::register_passkey),
        )
        .route(
            "/t/{tenant}/account/passkeys/{passkey}",
            patch(crate::account::rename_passkey).delete(crate::account::delete_passkey),
        )
        .route(
            "/t/{tenant}/account/social/{connector}/authorize",
            get(crate::social::account_link_start),
        )
        .route(
            "/t/{tenant}/account/social/{connector}",
            delete(crate::social::unlink_account),
        )
}

/// The `/v1` management API — §6.2.
pub fn management_routes() -> Router<Arc<AppState>> {
    Router::new()
        // R3-06: absorb one account into another.
        .route(
            "/v1/accounts/{account}/merge",
            post(crate::account_merge::merge_account),
        )
        // R5-02: the policies those decisions are made from.
        .route(
            "/v1/instance-policies",
            put(crate::authorize_instance::upsert_instance_policy),
        )
        .route(
            "/v1/instance-policies/{resource_type}/{action}",
            delete(crate::authorize_instance::delete_instance_policy),
        )
        // R5-02: an instance-level decision.
        .route(
            "/v1/authorize/instance",
            post(crate::authorize_instance::authorize_instance),
        )
        // R6-06: the delegation graph, for a browser and for a verifier.
        .route(
            "/v1/orgs/{org}/agents/delegation-graph",
            get(crate::delegation_graph::delegation_graph),
        )
        // R6-06: cut a signed checkpoint at an organization's chain head.
        .route(
            "/v1/orgs/{org}/audit/checkpoints",
            post(crate::audit_checkpoint::create_org_checkpoint),
        )
        // R4-03: the SP's own signing key, supplied by an administrator (ADR 0012).
        .route(
            "/v1/saml/sp-key",
            get(crate::saml_keys::get_sp_key).put(crate::saml_keys::put_sp_key),
        )
        .route(
            "/v1/accounts",
            get(crate::management::list_accounts).post(crate::management::create_account),
        )
        // R3-05. `import`/`imports`/`export` are static segments under a path that also has
        // `/v1/accounts/{id}`; matchit resolves a static segment before a parameter.
        .route(
            "/v1/accounts/import",
            post(crate::account_bulk::import_accounts),
        )
        .route(
            "/v1/accounts/imports/{job}",
            get(crate::account_bulk::get_import_job),
        )
        .route(
            "/v1/accounts/export",
            get(crate::account_bulk::export_accounts),
        )
        .route("/v1/me", get(crate::management::get_me))
        .route(
            "/v1/tenant",
            get(crate::management::get_tenant).patch(crate::management::update_tenant),
        )
        .route(
            "/v1/tenant-domains",
            get(crate::domains::list_domains).post(crate::domains::create_domain),
        )
        .route(
            "/v1/tenant-domains/{host}",
            get(crate::domains::get_domain).delete(crate::domains::delete_domain),
        )
        .route(
            "/v1/tenant-domains/{host}/verify",
            post(crate::domains::verify_domain),
        )
        .route(
            "/v1/tenant-domains/{host}/activate",
            post(crate::domains::activate_domain),
        )
        .route(
            "/v1/tenant-domains/{host}/revoke",
            post(crate::domains::revoke_domain),
        )
        .route(
            "/v1/tenant-domains/{host}/renew",
            post(crate::domains::renew_domain),
        )
        .route(
            "/v1/tenant-domains/{host}/recheck",
            post(crate::domains::recheck_domain),
        )
        .route(
            "/v1/usage",
            get(crate::management::get_usage).patch(crate::management::update_usage),
        )
        .route(
            "/v1/accounts/{id}",
            get(crate::management::get_account)
                .patch(crate::management::update_account)
                .delete(crate::management::delete_account),
        )
        .route(
            "/v1/accounts/{id}/sessions",
            get(crate::management::list_account_sessions)
                .delete(crate::management::revoke_account_sessions),
        )
        .route(
            "/v1/accounts/{id}/sessions/{session}",
            delete(crate::management::revoke_account_session),
        )
        .route(
            "/v1/accounts/{id}/security",
            get(crate::management::get_account_security),
        )
        .route(
            "/v1/accounts/{id}/password-reset",
            post(crate::management::reset_account_password),
        )
        .route(
            "/v1/mcp-servers",
            get(crate::mcp_servers::list_mcp_servers).post(crate::mcp_servers::create_mcp_server),
        )
        .route(
            "/v1/mcp-servers/{name}",
            get(crate::mcp_servers::get_mcp_server)
                .patch(crate::mcp_servers::update_mcp_server)
                .delete(crate::mcp_servers::delete_mcp_server),
        )
        .route(
            "/v1/accounts/{id}/mfa",
            delete(crate::management::reset_account_mfa),
        )
        .route(
            "/v1/accounts/{id}/passkeys/{passkey}",
            delete(crate::management::delete_account_passkey),
        )
        // R3-04. The values live under the account, the definitions are tenant-wide; splitting the
        // two keeps "who may define a field" and "who may set a value" separate permissions.
        .route(
            "/v1/custom-fields",
            get(crate::custom_fields::list_definitions)
                .post(crate::custom_fields::create_definition),
        )
        .route(
            "/v1/custom-fields/{key}",
            patch(crate::custom_fields::update_definition)
                .delete(crate::custom_fields::delete_definition),
        )
        .route(
            "/v1/accounts/{id}/custom-fields",
            get(crate::custom_fields::get_account_values)
                .put(crate::custom_fields::put_account_values),
        )
        .route(
            "/v1/orgs",
            get(crate::orgs::list_orgs).post(crate::orgs::create_org),
        )
        .route(
            "/v1/orgs/{org}",
            get(crate::orgs::get_org).patch(crate::orgs::update_org),
        )
        .route(
            "/v1/orgs/{org}/members",
            get(crate::management::list_members).post(crate::management::add_member),
        )
        .route(
            "/v1/orgs/{org}/members/{account}",
            patch(crate::management::update_member).delete(crate::management::remove_member),
        )
        .route(
            "/v1/orgs/{org}/email-domains",
            get(crate::orgs::list_email_domains).post(crate::orgs::add_email_domain),
        )
        .route(
            "/v1/orgs/{org}/email-domains/{domain}",
            delete(crate::orgs::remove_email_domain),
        )
        .route(
            "/v1/orgs/{org}/invitations",
            get(crate::orgs::list_invitations).post(crate::orgs::create_invitation),
        )
        .route(
            "/v1/orgs/{org}/invitations/{invitation}",
            delete(crate::orgs::revoke_invitation),
        )
        .route(
            "/v1/orgs/{org}/roles",
            get(crate::org_roles::list_org_roles).post(crate::org_roles::create_org_role),
        )
        .route(
            "/v1/orgs/{org}/roles/{role}",
            patch(crate::org_roles::update_org_role).delete(crate::org_roles::delete_org_role),
        )
        .route(
            "/v1/orgs/{org}/members/{account}/roles",
            get(crate::org_roles::list_member_roles).post(crate::org_roles::assign_member_role),
        )
        .route(
            "/v1/orgs/{org}/members/{account}/roles/{role}",
            delete(crate::org_roles::unassign_member_role),
        )
        .route(
            "/v1/orgs/{org}/agents",
            get(crate::management::list_agents).post(crate::management::create_agent),
        )
        .route(
            "/v1/orgs/{org}/agents/{agent}",
            get(crate::management::get_agent).patch(crate::management::update_agent),
        )
        .route(
            "/v1/orgs/{org}/agents/{agent}/keys",
            post(crate::management::register_agent_key),
        )
        .route(
            "/v1/orgs/{org}/agents/{agent}/keys/{key}",
            delete(crate::management::revoke_agent_key),
        )
        .route(
            "/v1/orgs/{org}/grants",
            get(crate::management::list_grants).post(crate::management::create_grant),
        )
        .route(
            "/v1/orgs/{org}/grants/{grant}",
            delete(crate::management::revoke_grant),
        )
        .route(
            "/v1/delivery/queue",
            get(crate::management::delivery_queue),
        )
        .route("/v1/audit", get(crate::management::list_tenant_audit))
        .route(
            "/v1/audit/verify",
            get(crate::management::verify_tenant_audit),
        )
        .route(
            "/v1/audit/export",
            get(crate::audit_export::export_tenant_audit),
        )
        .route(
            "/v1/api-keys",
            get(crate::api_keys::list_api_keys).post(crate::api_keys::create_api_key),
        )
        .route(
            "/v1/api-keys/{key}/rotate",
            post(crate::api_keys::rotate_api_key),
        )
        .route(
            "/v1/api-keys/{key}/purge",
            post(crate::api_keys::purge_api_key),
        )
        .route(
            "/v1/api-keys/{key}",
            get(crate::api_keys::get_api_key).delete(crate::api_keys::revoke_api_key),
        )
        .route("/v1/orgs/{org}/audit", get(crate::management::list_audit))
        .route(
            "/v1/orgs/{org}/audit/export",
            get(crate::audit_export::export_org_audit),
        )
        .route(
            "/v1/orgs/{org}/audit/verify",
            get(crate::management::verify_audit),
        )
        .route(
            "/v1/connectors",
            get(crate::social::list_connectors).post(crate::social::create_connector),
        )
        .route(
            "/v1/connectors/{connector}",
            patch(crate::social::update_connector).delete(crate::social::delete_connector),
        )
        .route(
            "/v1/sso-connectors",
            get(crate::sso::list_sso_connectors).post(crate::sso::create_sso_connector),
        )
        .route(
            "/v1/sso-connectors/{connector}",
            delete(crate::sso::delete_sso_connector),
        )
        .route(
            "/v1/ldap-connectors",
            get(crate::ldap::list_ldap_connectors).post(crate::ldap::create_ldap_connector),
        )
        .route(
            "/v1/ldap-connectors/{connector}",
            get(crate::ldap::get_ldap_connector)
                .patch(crate::ldap::update_ldap_connector)
                .delete(crate::ldap::delete_ldap_connector),
        )
        .route(
            "/v1/saml-connectors",
            get(crate::saml::list_saml_connectors).post(crate::saml::create_saml_connector),
        )
        .route(
            "/v1/saml-connectors/{connector}",
            delete(crate::saml::delete_saml_connector),
        )
        .route(
            "/v1/clients",
            get(crate::clients::list_clients).post(crate::clients::create_client),
        )
        .route(
            "/v1/clients/{client}",
            get(crate::clients::get_client)
                .patch(crate::clients::update_client)
                .delete(crate::clients::delete_client),
        )
        .route(
            "/v1/clients/{client}/secret",
            post(crate::clients::rotate_client_secret),
        )
        // R3: the allowlist that narrows an application to a set of accounts, roles, orgs or groups.
        .route(
            "/v1/clients/{client}/access-rules",
            get(crate::clients::get_client_access_rules)
                .put(crate::clients::replace_client_access_rules),
        )
        .route(
            "/v1/sign-in-experience",
            get(crate::management::get_sign_in_experience)
                .patch(crate::management::update_sign_in_experience),
        )
        .route(
            "/v1/sign-in-copy",
            get(crate::copy::get_sign_in_copy).patch(crate::copy::update_sign_in_copy),
        )
        .route(
            "/v1/rate-limits",
            get(crate::management::get_rate_limits).patch(crate::management::update_rate_limits),
        )
        .route(
            "/v1/email-templates",
            get(crate::message_templates::list_email_templates),
        )
        .route(
            "/v1/email-templates/{purpose}",
            patch(crate::message_templates::update_email_template)
                .delete(crate::message_templates::reset_email_template),
        )
        .route(
            "/v1/message-templates",
            get(crate::message_templates::list_message_templates),
        )
        .route(
            "/v1/message-templates/{purpose}/{locale}",
            patch(crate::message_templates::update_message_template)
                .delete(crate::message_templates::delete_message_template),
        )
        .route(
            "/v1/message-templates/{purpose}/{locale}/restore",
            post(crate::message_templates::restore_message_template),
        )
        .route(
            "/v1/email-connector",
            get(crate::email_connector::get_email_connector)
                .patch(crate::email_connector::update_email_connector)
                .delete(crate::email_connector::delete_email_connector),
        )
        .route(
            "/v1/sms-connector",
            get(crate::email_connector::get_sms_connector)
                .patch(crate::email_connector::update_sms_connector)
                .delete(crate::email_connector::delete_sms_connector),
        )
        .route(
            "/v1/resources",
            get(crate::resources::list_resources).post(crate::resources::create_resource),
        )
        .route(
            "/v1/resources/{resource}",
            get(crate::resources::get_resource)
                .patch(crate::resources::update_resource)
                .delete(crate::resources::delete_resource),
        )
        .route(
            "/v1/roles",
            get(crate::management::list_roles).post(crate::management::create_role),
        )
        .route(
            "/v1/roles/{role}",
            patch(crate::management::update_role).delete(crate::management::delete_role),
        )
        .route(
            "/v1/accounts/{id}/roles/{role}",
            post(crate::management::assign_role).delete(crate::management::unassign_role),
        )
        .route(
            "/v1/webhooks",
            get(crate::webhooks::list_webhooks).post(crate::webhooks::create_webhook),
        )
        .route(
            "/v1/workload-trust",
            get(crate::workload_trust::list_workload_trust)
                .post(crate::workload_trust::create_workload_trust),
        )
        .route(
            "/v1/workload-trust/{id}",
            delete(crate::workload_trust::delete_workload_trust),
        )
        .route(
            "/v1/hooks",
            get(crate::hooks::list_hooks).post(crate::hooks::create_hook),
        )
        .route(
            "/v1/hooks/{hook}",
            patch(crate::hooks::update_hook).delete(crate::hooks::delete_hook),
        )
        .route(
            "/v1/webhooks/{webhook}",
            patch(crate::webhooks::update_webhook).delete(crate::webhooks::delete_webhook),
        )
        .route(
            "/v1/webhooks/{webhook}/secret",
            post(crate::webhooks::rotate_webhook_secret),
        )
        .route(
            "/v1/webhooks/{webhook}/deliveries",
            get(crate::webhooks::list_webhook_deliveries),
        )
        .route(
            "/v1/webhooks/{webhook}/dead-letters",
            get(crate::webhooks::list_webhook_dead_letters),
        )
        .route(
            "/v1/webhooks/{webhook}/deliveries/{delivery}/replay",
            post(crate::webhooks::replay_webhook_delivery),
        )
        .route(
            "/v1/signing-keys",
            get(crate::management::list_signing_keys),
        )
        .route(
            "/v1/signing-keys/rotate",
            post(crate::management::rotate_signing_key),
        )
        .route(
            "/v1/signing-keys/{key}/retire",
            post(crate::management::retire_signing_key),
        )
        .route(
            "/v1/signing-keys/{key}",
            delete(crate::management::delete_signing_key),
        )
}

/// `/internal/*` — §6.3. The gateway must never proxy this group.
///
/// `/internal/mail` is the dev/CI outbox reader: its payload carries the verification code in
/// plaintext, so the route is mounted only outside `prod`. In production it does not exist at all,
/// which is a `404` rather than an authentication failure.
pub fn internal_routes(production: bool) -> Router<Arc<AppState>> {
    let routes = Router::new()
        .route(
            "/internal/audit",
            post(crate::internal::append_audit).get(crate::internal::tenant_audit),
        )
        .route(
            "/internal/tenants",
            get(crate::internal::active_tenants),
        )
        .route(
            "/internal/tenants/{slug}/jwks",
            get(crate::internal::tenant_jwks),
        )
        .route(
            "/internal/tenants/{slug}/issuer",
            get(crate::internal::tenant_issuer),
        )
        // R6-04: the revocation log as Server-Sent Events. A verifier that misses events resumes
        // with `Last-Event-ID`, so a disconnect is not a silent gap in what it knows.
        .route(
            "/internal/tenants/{slug}/revocations",
            get(crate::revocations::stream_revocations),
        )
        .route("/internal/health", get(crate::internal::health));
    if production {
        routes
    } else {
        routes.route("/internal/mail", get(crate::internal::latest_mail))
    }
}

/// `GET /healthz` — always `200` with `{"status":"ok"}`.
#[utoipa::path(
    get,
    path = "/healthz",
    tag = "meta",
    summary = "Liveness",
    description = "Always 200 with {\"status\":\"ok\"} while the process can serve.",
    responses(
        (status = 200, description = "The server is alive.", body = HealthResponse)
    )
)]
pub(crate) async fn healthz() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// `GET /readyz` — probes the control database (`SELECT 1`) with a short timeout.
#[utoipa::path(
    get,
    path = "/readyz",
    tag = "meta",
    summary = "Readiness",
    description = "Probes the control database with `SELECT 1`. Returns 200 when reachable and 503 otherwise.",
    responses(
        (status = 200, description = "The server and control database are ready.", body = ReadyResponse),
        (status = 503, description = "The control database is unreachable or timed out.", body = ReadyResponse)
    )
)]
pub(crate) async fn readyz(
    State(state): State<Arc<AppState>>,
) -> (StatusCode, Json<ReadyResponse>) {
    let probe = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        sqlx::query("SELECT 1").execute(state.store.control()),
    )
    .await;
    match probe {
        Ok(Ok(_)) => (
            StatusCode::OK,
            Json(ReadyResponse {
                status: "ready",
                db: "ok",
            }),
        ),
        Ok(Err(_)) | Err(_) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(ReadyResponse {
                status: "unavailable",
                db: "error",
            }),
        ),
    }
}

/// `GET /version` — the crate version, as compiled.
#[utoipa::path(
    get,
    path = "/version",
    tag = "meta",
    summary = "Build version",
    responses(
        (status = 200, description = "The binary's name and version.", body = VersionResponse)
    )
)]
pub(crate) async fn version() -> Json<VersionResponse> {
    Json(VersionResponse {
        name: env!("CARGO_PKG_NAME"),
        version: env!("CARGO_PKG_VERSION"),
    })
}

/// The `/healthz` body — §6.1.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct HealthResponse {
    /// Always `"ok"`; the endpoint does not answer otherwise.
    pub status: &'static str,
}

/// The `/readyz` body — §6.1.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct ReadyResponse {
    /// `"ready"` when dependencies respond; `"unavailable"` otherwise.
    pub status: &'static str,
    /// `"ok"` when the control database answers `SELECT 1`; `"error"` otherwise.
    pub db: &'static str,
}

/// The `/version` body.
#[derive(Debug, Serialize, utoipa::ToSchema)]
pub struct VersionResponse {
    /// The binary's package name.
    pub name: &'static str,
    /// The version it was built from.
    pub version: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// How many operations in the full document — the generated one plus the `SURFACE` overlay —
    /// carry a response schema.
    ///
    /// The overlay is included on purpose. `openapi_document()` alone sees only the operations
    /// `utoipa` derived from `#[utoipa::path]`, which is exactly the set that already has a schema;
    /// measuring over it would report a flattering ratio and hide the overlay's operations, which
    /// are the ones without one. `> 0` here means R8-09 is measured over everything the document
    /// publishes.
    fn operations_with_response_schema() -> (usize, usize) {
        let document = openapi_value();
        let mut with_schema = 0usize;
        let mut total = 0usize;
        let Some(paths) = document.get("paths").and_then(serde_json::Value::as_object) else {
            return (0, 0);
        };
        for operations in paths.values() {
            let Some(operations) = operations.as_object() else {
                continue;
            };
            for (method, operation) in operations {
                if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    continue;
                }
                total += 1;
                let has_schema = operation
                    .get("responses")
                    .and_then(serde_json::Value::as_object)
                    .map(|responses| {
                        responses.values().any(|response| {
                            response
                                .get("content")
                                .and_then(serde_json::Value::as_object)
                                .is_some_and(|content| !content.is_empty())
                        })
                    })
                    .unwrap_or(false);
                if has_schema {
                    with_schema += 1;
                }
            }
        }
        (with_schema, total)
    }

    /// Every `(path, method)` the document publishes, sorted, with the method normalised.
    fn documented_operations() -> Vec<(String, String)> {
        let document = openapi_value();
        let mut out = Vec::new();
        let Some(paths) = document.get("paths").and_then(serde_json::Value::as_object) else {
            return out;
        };
        for (path, operations) in paths {
            let Some(operations) = operations.as_object() else {
                continue;
            };
            for method in operations.keys() {
                if matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    out.push((path.clone(), method.clone()));
                }
            }
        }
        out.sort();
        out
    }

    /// Every `(path, method)` the router declares in `SURFACE`, sorted.
    fn declared_operations() -> Vec<(String, String)> {
        let mut out = Vec::new();
        for (path, methods, _) in SURFACE {
            for method in *methods {
                out.push(((*path).to_owned(), (*method).to_owned()));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn the_documented_response_schema_coverage_never_regresses() {
        let (with_schema, total) = operations_with_response_schema();
        assert!(
            total > 0,
            "the document must describe at least one operation"
        );
        // The floor tracks the operations that already carry a schema; raising it is the point of
        // R8-09. It is measured over the **whole** published surface (generated + overlay), so an
        // overlay-only operation counts against it — that is what makes it a floor and not a
        // formality. 22% is the value when the measurement was widened to the whole surface;
        // filling in a schema only ever raises it, adding an endpoint without one must be
        // justified here.
        assert!(
            with_schema * 100 >= total * 22,
            "response schema coverage fell to {with_schema}/{total}; R8-09 requires it to climb"
        );
    }

    /// Every operation says how it authenticates, and the public ones say so explicitly.
    ///
    /// A generated client that has to guess between "no security" and "the overlay forgot" will
    /// guess wrong. The prefixes are the deployment's own: `/v1` is management, `/scim/v2` is
    /// management-credentialed SCIM, `/mcp` is the data plane, `/account` is the end user's session,
    /// and everything else (discovery, JWKS, authorize, token, PAR, device, introspect, revoke)
    /// authenticates inside the request and is published as `[]`.
    #[test]
    fn every_operation_declares_its_security() {
        let document = openapi_value();
        let paths = document["paths"]
            .as_object()
            .expect("the document has paths");
        let mut missing: Vec<String> = Vec::new();
        let mut overclaiming: Vec<String> = Vec::new();
        for (path, operations) in paths {
            let Some(operations) = operations.as_object() else {
                continue;
            };
            for (method, operation) in operations {
                if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                    continue;
                }
                let security = operation
                    .get("security")
                    .and_then(serde_json::Value::as_array);
                let Some(security) = security else {
                    missing.push(format!("{method} {path}"));
                    continue;
                };
                let protected = path.starts_with("/v1/")
                    || path.contains("/scim/v2/")
                    || path.contains("/mcp/")
                    || path.contains("/account/");
                if protected && security.is_empty() {
                    missing.push(format!("{method} {path}"));
                }
                if !protected && !security.is_empty() {
                    overclaiming.push(format!("{method} {path}"));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "these operations do not declare how to authenticate: {missing:?}"
        );
        assert!(
            overclaiming.is_empty(),
            "these protocol operations claim a scheme they do not use: {overclaiming:?}"
        );
    }

    /// A `$ref` into `components.schemas` that names nothing is a broken client, not a warning.
    #[test]
    fn every_response_schema_reference_resolves() {
        let document = openapi_value();
        let schemas = document["components"]["schemas"]
            .as_object()
            .expect("the document has components.schemas");
        let mut resolved = 0usize;
        let mut broken: Vec<String> = Vec::new();
        if let Some(paths) = document["paths"].as_object() {
            for (path, operations) in paths {
                let Some(operations) = operations.as_object() else {
                    continue;
                };
                for (method, operation) in operations {
                    let Some(reference) = operation["responses"]["200"]["content"]
                        ["application/json"]["schema"]["$ref"]
                        .as_str()
                    else {
                        continue;
                    };
                    let name = reference.rsplit('/').next().unwrap_or(reference);
                    if schemas.contains_key(name) {
                        resolved += 1;
                    } else {
                        broken.push(format!("{method} {path} -> {name}"));
                    }
                }
            }
        }
        assert!(broken.is_empty(), "unresolved response schemas: {broken:?}");
        assert!(
            resolved >= RESPONSE_SCHEMAS.len(),
            "only {resolved} response schemas resolved, but {} are declared",
            RESPONSE_SCHEMAS.len()
        );
        // Every name the overlay asks for must be there, even if its operation is missing.
        for (_, _, name) in RESPONSE_SCHEMAS {
            assert!(
                schemas.contains_key(*name),
                "{name} is referenced but not registered"
            );
        }
    }

    /// A scheme with no description, or a reference to one that is not declared, tells a reader
    /// nothing about how to authenticate.
    #[test]
    fn every_documented_security_scheme_is_usable() {
        let document = openapi_value();
        let schemes = document["components"]["securitySchemes"]
            .as_object()
            .expect("the document declares schemes");
        for (name, scheme) in schemes {
            let described = scheme["description"]
                .as_str()
                .is_some_and(|text| !text.trim().is_empty());
            assert!(described, "the scheme {name} has no description");
        }
        if let Some(paths) = document["paths"].as_object() {
            for (path, operations) in paths {
                let Some(operations) = operations.as_object() else {
                    continue;
                };
                for (method, operation) in operations {
                    let Some(security) = operation["security"].as_array() else {
                        continue;
                    };
                    for requirement in security {
                        let Some(requirement) = requirement.as_object() else {
                            continue;
                        };
                        for scheme_name in requirement.keys() {
                            assert!(
                                schemes.contains_key(scheme_name),
                                "{method} {path} requires {scheme_name}, which is not declared"
                            );
                        }
                    }
                }
            }
        }
    }

    /// The inline schemas are the shapes the derive cannot see; they are registered once, by name.
    #[test]
    fn inline_schemas_are_registered_once() {
        let document = openapi_value();
        let schemas = document["components"]["schemas"]
            .as_object()
            .expect("the document has components.schemas");
        let inline = crate::openapi::inline_schemas();
        for name in inline.keys() {
            assert!(schemas.contains_key(name), "{name} is missing");
        }
        let mut names: Vec<&String> = inline.keys().collect();
        let declared = names.len();
        names.dedup();
        assert_eq!(declared, names.len(), "an inline schema name repeats");
    }

    /// The drift check R8-09's acceptance names: **every operation the router declares is
    /// documented**.
    ///
    /// The older spot check asserted thirteen hand-picked paths, which cannot notice the failure it
    /// exists to catch — a route added to `SURFACE` and forgotten everywhere else. Comparing the
    /// whole declared set against the document does, and the message names the missing pairs.
    ///
    /// The check is deliberately one-directional. `SURFACE` lists the operations that are
    /// documented *by overlay* — a summary and a placeholder response. The typed slice
    /// (`/healthz`, `/version`, `/metrics`, `/v1/rate-limits`, and the annotated management
    /// operations such as `/v1/clients` and `/v1/hooks`) is documented from its `#[utoipa::path]`
    /// attributes and is not in `SURFACE` at all, so demanding the reverse direction would fail on
    /// every correctly annotated endpoint. `every_documented_operation_declares_at_least_one_response`
    /// covers the other side: everything published answers with something.
    #[test]
    fn every_declared_operation_is_documented() {
        let documented = documented_operations();
        let declared = declared_operations();

        let undocumented: Vec<_> = declared
            .iter()
            .filter(|op| !documented.contains(op))
            .collect();
        assert!(
            undocumented.is_empty(),
            "these mounted operations are missing from the OpenAPI document: {undocumented:?}"
        );

        // A duplicate in SURFACE would make the set comparison pass while the router still mounts
        // one of them — the drift this test exists to prevent, one level down.
        let mut unique = declared.clone();
        unique.dedup();
        assert_eq!(
            unique.len(),
            declared.len(),
            "SURFACE lists the same path and method twice"
        );
    }

    /// Every documented operation answers with at least one response, even the overlay's ones.
    ///
    /// The overlay writes a placeholder `200` with a description and no body. That is a documented
    /// gap, not a missing operation: a client generator can still emit a method, it just cannot
    /// type the result. This pins the weaker invariant that the operation describes *something*, so
    /// a future edit cannot drop the placeholder and leave an operation with no responses at all.
    #[test]
    fn every_documented_operation_declares_at_least_one_response() {
        let document = openapi_value();
        let mut offenders: Vec<String> = Vec::new();
        if let Some(paths) = document.get("paths").and_then(serde_json::Value::as_object) {
            for (path, operations) in paths {
                let Some(operations) = operations.as_object() else {
                    continue;
                };
                for (method, operation) in operations {
                    if !matches!(method.as_str(), "get" | "post" | "put" | "patch" | "delete") {
                        continue;
                    }
                    let responses = operation
                        .get("responses")
                        .and_then(serde_json::Value::as_object)
                        .map(|r| r.len())
                        .unwrap_or(0);
                    if responses == 0 {
                        offenders.push(format!("{method} {path}"));
                    }
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "operations with no documented response: {offenders:?}"
        );
    }

    #[test]
    fn the_health_body_is_exactly_the_contract_shape() {
        let value = serde_json::to_value(HealthResponse { status: "ok" }).expect("serializes");
        assert_eq!(value, serde_json::json!({"status": "ok"}));
    }

    #[test]
    fn the_ready_body_matches_both_contract_shapes() {
        let ready = serde_json::to_value(ReadyResponse {
            status: "ready",
            db: "ok",
        })
        .expect("serializes");
        assert_eq!(ready, serde_json::json!({"status": "ready", "db": "ok"}));

        let unavailable = serde_json::to_value(ReadyResponse {
            status: "unavailable",
            db: "error",
        })
        .expect("serializes");
        assert_eq!(
            unavailable,
            serde_json::json!({"status": "unavailable", "db": "error"})
        );
    }

    #[test]
    fn the_version_body_names_the_binary() {
        let value = serde_json::to_value(VersionResponse {
            name: env!("CARGO_PKG_NAME"),
            version: env!("CARGO_PKG_VERSION"),
        })
        .expect("serializes");
        assert_eq!(value["name"], "monaca-server");
        assert!(value["version"].as_str().expect("version").contains('.'));
    }
}
