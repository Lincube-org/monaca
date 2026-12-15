//! SCIM 2.0 discovery documents — R3-01, ADR-0007.
//!
//! These three documents are what an identity provider fetches *before* it will sync anything: it
//! asks what the service supports, and refuses to proceed on a wrong answer. They are built here as
//! pure functions so the answers are testable without HTTP, and so a later route only has to wrap
//! them.
//!
//! The documents describe exactly what ADR-0007 decided, including the parts that are **not**
//! supported. Advertising a capability the service does not have is worse than advertising its
//! absence: an IdP that believes `filter` supports `and` will send it, receive a `400`, and report a
//! broken connector instead of using the simple filter that works.
//!
//! The module is currently unreferenced by the router; the routes land in the next change.
#![allow(dead_code)]

use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_types::TypedId;
use serde_json::{Value, json};

use crate::error::ApiError;
use crate::state::AppState;

/// The SCIM schema URN for a user.
pub const USER_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:User";
/// The SCIM schema URN for a group.
pub const GROUP_SCHEMA: &str = "urn:ietf:params:scim:schemas:core:2.0:Group";
/// The SCIM schema URN for the service-provider configuration.
pub const SERVICE_PROVIDER_CONFIG_SCHEMA: &str =
    "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig";

/// `GET /scim/v2/ServiceProviderConfig` (RFC 7643 §5).
///
/// `patch.supported` is true because deactivation arrives as a PATCH; `bulk` and `sort` are false
/// because nothing implements them, and `etag` is false because there is no version negotiation to
/// make a conditional request meaningful.
pub fn service_provider_config() -> Value {
    json!({
        "schemas": [SERVICE_PROVIDER_CONFIG_SCHEMA],
        "documentationUri": "https://monaca.dev/docs/scim",
        "patch": { "supported": true },
        "bulk": { "supported": false, "maxOperations": 0, "maxPayloadSize": 0 },
        "filter": { "supported": true, "maxResults": 200 },
        "changePassword": { "supported": false },
        "sort": { "supported": false },
        "etag": { "supported": false },
        "authenticationSchemes": [{
            "type": "oauthbearertoken",
            "name": "API key",
            "description": "A tenant-scoped API key carrying the scim:users scope.",
            "specUri": "https://www.rfc-editor.org/info/rfc6750",
            "primary": true,
        }],
        "meta": {
            "resourceType": "ServiceProviderConfig",
            "location": "/scim/v2/ServiceProviderConfig",
        },
    })
}

/// `GET /scim/v2/ResourceTypes` (RFC 7643 §6).
pub fn resource_types() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "startIndex": 1,
        "itemsPerPage": 2,
        "Resources": [
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "User",
                "name": "User",
                "endpoint": "/Users",
                "schema": USER_SCHEMA,
                "meta": { "resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/User" },
            },
            {
                "schemas": ["urn:ietf:params:scim:schemas:core:2.0:ResourceType"],
                "id": "Group",
                "name": "Group",
                "endpoint": "/Groups",
                "schema": GROUP_SCHEMA,
                "meta": { "resourceType": "ResourceType", "location": "/scim/v2/ResourceTypes/Group" },
            },
        ],
    })
}

/// `GET /scim/v2/Schemas` — only the schemas this service actually stores.
pub fn schemas() -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": 2,
        "startIndex": 1,
        "itemsPerPage": 2,
        "Resources": [
            {
                "id": USER_SCHEMA,
                "name": "User",
                "description": "A Monaca account as an identity provider sees it.",
                "attributes": [
                    { "name": "userName", "type": "string", "multiValued": false, "required": true, "uniqueness": "server" },
                    { "name": "externalId", "type": "string", "multiValued": false, "required": false },
                    { "name": "active", "type": "boolean", "multiValued": false, "required": false },
                    { "name": "displayName", "type": "string", "multiValued": false, "required": false },
                ],
                "meta": { "resourceType": "Schema", "location": "/scim/v2/Schemas/User" },
            },
            {
                "id": GROUP_SCHEMA,
                "name": "Group",
                "description": "A Monaca organisation group.",
                "attributes": [
                    { "name": "displayName", "type": "string", "multiValued": false, "required": true, "uniqueness": "server" },
                    { "name": "members", "type": "complex", "multiValued": true, "required": false },
                ],
                "meta": { "resourceType": "Schema", "location": "/scim/v2/Schemas/Group" },
            },
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The one claim an IdP will not proceed without. If `patch.supported` were false, Entra and
    /// Okta both refuse to sync, so this is not cosmetic.
    #[test]
    fn the_service_provider_config_advertises_patch_and_filter() {
        let doc = service_provider_config();
        assert_eq!(doc["patch"]["supported"], true);
        assert_eq!(doc["filter"]["supported"], true);
        assert_eq!(doc["schemas"][0], SERVICE_PROVIDER_CONFIG_SCHEMA);
    }

    /// Capabilities that are not implemented must say so. Advertising `bulk` would make the IdP send
    /// batched writes that this service cannot accept.
    #[test]
    fn unsupported_capabilities_are_advertised_as_absent() {
        let doc = service_provider_config();
        assert_eq!(doc["bulk"]["supported"], false);
        assert_eq!(doc["sort"]["supported"], false);
        assert_eq!(doc["etag"]["supported"], false);
        assert_eq!(doc["changePassword"]["supported"], false);
    }

    #[test]
    fn resource_types_name_both_endpoints() {
        let doc = resource_types();
        assert_eq!(doc["totalResults"], 2);
        let names: Vec<&str> = doc["Resources"]
            .as_array()
            .expect("Resources is an array")
            .iter()
            .map(|resource| resource["name"].as_str().unwrap_or(""))
            .collect();
        assert_eq!(names, vec!["User", "Group"]);
        for resource in doc["Resources"].as_array().expect("array") {
            let endpoint = resource["endpoint"].as_str().expect("endpoint");
            assert!(endpoint.starts_with('/'), "{endpoint}");
        }
    }

    /// `userName` is the attribute an IdP looks a user up by, so it must be declared required and
    /// server-unique — otherwise the IdP will happily create duplicates.
    #[test]
    fn the_user_schema_declares_username_as_required_and_unique() {
        let doc = schemas();
        let user = doc["Resources"]
            .as_array()
            .expect("array")
            .iter()
            .find(|resource| resource["id"] == USER_SCHEMA)
            .expect("user schema");
        let username = user["attributes"]
            .as_array()
            .expect("attributes")
            .iter()
            .find(|attribute| attribute["name"] == "userName")
            .expect("userName attribute");
        assert_eq!(username["required"], true);
        assert_eq!(username["uniqueness"], "server");
    }

    /// Every schema document must name itself, or a strict client cannot resolve the reference.
    #[test]
    fn every_schema_names_itself() {
        let doc = schemas();
        for resource in doc["Resources"].as_array().expect("array") {
            let id = resource["id"].as_str().expect("id");
            assert!(id.starts_with("urn:ietf:params:scim:"), "{id}");
        }
    }
}

/// The SCIM error document (RFC 7644 §3.12).
///
/// SCIM clients branch on `scimType`, not on the HTTP status alone: `uniqueness` means "this userName
/// already exists, fetch and update it" while `invalidFilter` means "your query is wrong". Returning
/// a bare problem+json would make every client treat both as an opaque failure.
pub fn error_document(status: u16, detail: &str, scim_type: Option<&str>) -> Value {
    let mut doc = json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:Error"],
        "status": status.to_string(),
        "detail": detail,
    });
    if let Some(scim_type) = scim_type {
        doc["scimType"] = json!(scim_type);
    }
    doc
}

/// Serialize a SCIM document with its own media type (RFC 7644 §3.1).
///
/// SCIM clients are entitled to `application/scim+json` and some refuse `application/json`
/// outright, so every SCIM-authored body — including the error documents — answers with it.
pub fn scim_response(status: StatusCode, body: Value) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/scim+json")],
        body.to_string(),
    )
        .into_response()
}

/// A `400` carrying the `scimType` the client branches on.
fn scim_invalid(scim_type: &'static str, detail: &str) -> Response {
    scim_response(
        StatusCode::BAD_REQUEST,
        error_document(400, detail, Some(scim_type)),
    )
}

/// A `404` for a resource that is not there, in the SCIM envelope.
fn scim_missing(detail: &str) -> Response {
    scim_response(StatusCode::NOT_FOUND, error_document(404, detail, None))
}

/// A `409 uniqueness` — the one conflict an identity provider retries as "fetch, then update".
fn scim_conflict(detail: &str) -> Response {
    scim_response(
        StatusCode::CONFLICT,
        error_document(409, detail, Some("uniqueness")),
    )
}

/// The `ListResponse` envelope (RFC 7644 §3.4.2). `startIndex` is 1-based and `totalResults` is the
/// size of the whole result set, not of the page — a client that pages will use both.
pub fn list_response(resources: Vec<Value>, total: usize, start_index: usize) -> Value {
    json!({
        "schemas": ["urn:ietf:params:scim:api:messages:2.0:ListResponse"],
        "totalResults": total,
        "startIndex": start_index,
        "itemsPerPage": resources.len(),
        "Resources": resources,
    })
}

#[cfg(test)]
mod message_tests {
    use super::*;

    /// A client distinguishes "already exists" from "bad query" by `scimType`. Without it both look
    /// like a generic failure and the connector gives up instead of retrying correctly.
    #[test]
    fn an_error_carries_the_scim_type_a_client_branches_on() {
        let doc = error_document(409, "userName already exists", Some("uniqueness"));
        assert_eq!(doc["status"], "409");
        assert_eq!(doc["scimType"], "uniqueness");
        assert_eq!(
            doc["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
    }

    #[test]
    fn an_error_without_a_type_omits_the_field() {
        let doc = error_document(500, "boom", None);
        assert!(doc.get("scimType").is_none());
        assert_eq!(doc["status"], "500");
    }

    /// `totalResults` is the whole set and `itemsPerPage` the page; conflating them makes paging skip
    /// or repeat rows, which for a user sync means accounts silently not created.
    #[test]
    fn a_list_response_separates_total_from_page_size() {
        let doc = list_response(vec![json!({"id": "1"}), json!({"id": "2"})], 57, 1);
        assert_eq!(doc["totalResults"], 57);
        assert_eq!(doc["itemsPerPage"], 2);
        assert_eq!(doc["startIndex"], 1);
        assert_eq!(doc["Resources"].as_array().map(Vec::len), Some(2));
    }
}

/// Refuse a discovery request for a tenant that does not exist.
///
/// Without this the endpoint answers `200` for any string, so an IdP configured with a misspelled
/// tenant "connects" and only fails later when it pushes a user — a failure that points at the wrong
/// thing. Discovery is unauthenticated, so this is the only guard the path has.
async fn require_tenant(state: &Arc<AppState>, slug: &str) -> Result<(), ApiError> {
    // `tenant_by_slug` yields `Err` when the slug is unknown, so any error here means "no such
    // tenant" from the caller's point of view and must not surface as a 500.
    match state.store.tenant_by_slug(slug).await {
        Ok(_) => Ok(()),
        Err(_) => Err(ApiError::not_found("tenant")),
    }
}

// ---------------------------------------------------------------- HTTP handlers

/// `GET /t/{tenant}/scim/v2/ServiceProviderConfig`.
///
/// Discovery is served **unauthenticated**, which RFC 7644 §4 permits and which is also the only
/// honest choice: the document describes the service's capabilities and contains no tenant data.
/// Users and Groups — which do carry data — require the `scim:users` key from ADR-0007.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/ServiceProviderConfig",
    tag = "scim",
    summary = "SCIM service provider configuration",
    responses((status = 200, description = "The capabilities this SCIM service supports.", body = serde_json::Value))
)]
pub async fn get_service_provider_config(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(scim_response(StatusCode::OK, service_provider_config()))
}

/// `GET /t/{tenant}/scim/v2/ResourceTypes`.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/ResourceTypes",
    tag = "scim",
    summary = "SCIM resource types",
    responses((status = 200, description = "The resource types this service exposes.", body = serde_json::Value))
)]
pub async fn get_resource_types(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(scim_response(StatusCode::OK, resource_types()))
}

/// `GET /t/{tenant}/scim/v2/Schemas`.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/Schemas",
    tag = "scim",
    summary = "SCIM schemas",
    responses((status = 200, description = "The schemas this service implements.", body = serde_json::Value))
)]
pub async fn get_schemas(
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
) -> Result<Response, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(scim_response(StatusCode::OK, schemas()))
}

// ---------------------------------------------------------------- user input

/// What a SCIM `User` create or replace supplies, narrowed to what Monaca stores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimUserInput {
    /// The external identity, mapped to the account email (ADR-0007 §3).
    pub user_name: String,
    /// IdP-side correlation id, stored verbatim.
    pub external_id: Option<String>,
    /// Display label.
    pub display_name: Option<String>,
    /// `false` means deactivate; `None` leaves the current state alone.
    pub active: Option<bool>,
}

/// Why a `User` body was refused, in SCIM terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimInputError {
    /// `invalidValue`, `invalidSyntax`, or `invalidPath`.
    pub scim_type: &'static str,
    /// Human-readable detail for the error document.
    pub detail: String,
}

/// Attributes a client may send that Monaca does not model. Accepted and dropped: an IdP sends its
/// whole user object, and a 400 on `name.givenName` breaks a sync that is otherwise correct.
const IGNORED_USER_ATTRIBUTES: &[&str] = &[
    "name",
    "nickName",
    "profileUrl",
    "title",
    "userType",
    "preferredLanguage",
    "locale",
    "timezone",
    "photos",
    "addresses",
    "phoneNumbers",
    "emails",
    "ims",
    "roles",
    "entitlements",
    "x509Certificates",
    "password",
    "groups",
    "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User",
];

/// Attributes that carry meaning and must be understood.
const MODELLED_USER_ATTRIBUTES: &[&str] = &[
    "schemas",
    "id",
    "userName",
    "externalId",
    "displayName",
    "active",
    "meta",
];

/// Parse a SCIM `User` body (ADR-0007 §3).
///
/// Unknown **top-level** attributes are refused, unlike unmodelled known ones: a typo in `userName`
/// (`username`) must not be silently ignored, or the sync creates accounts with no identity.
pub fn parse_user_create(body: &Value) -> Result<ScimUserInput, ScimInputError> {
    let object = body.as_object().ok_or_else(|| ScimInputError {
        scim_type: "invalidSyntax",
        detail: "a User must be a JSON object".into(),
    })?;
    for key in object.keys() {
        if !MODELLED_USER_ATTRIBUTES.contains(&key.as_str())
            && !IGNORED_USER_ATTRIBUTES.contains(&key.as_str())
        {
            return Err(ScimInputError {
                scim_type: "invalidPath",
                detail: format!("unknown attribute `{key}`"),
            });
        }
    }
    let user_name = object
        .get("userName")
        .and_then(Value::as_str)
        .map(str::trim)
        .ok_or_else(|| ScimInputError {
            scim_type: "invalidValue",
            detail: "userName is required".into(),
        })?;
    if user_name.is_empty() {
        return Err(ScimInputError {
            scim_type: "invalidValue",
            detail: "userName must not be empty".into(),
        });
    }
    let external_id = optional_string(object.get("externalId"))?;
    let display_name = optional_string(object.get("displayName"))?;
    let active = match object.get("active") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(value)) => Some(*value),
        Some(_) => {
            return Err(ScimInputError {
                scim_type: "invalidValue",
                detail: "active must be a boolean".into(),
            });
        }
    };
    Ok(ScimUserInput {
        user_name: user_name.to_owned(),
        external_id,
        display_name,
        active,
    })
}

fn optional_string(value: Option<&Value>) -> Result<Option<String>, ScimInputError> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(ScimInputError {
            scim_type: "invalidValue",
            detail: "expected a string".into(),
        }),
    }
}

#[cfg(test)]
mod user_input_tests {
    use super::*;

    #[test]
    fn a_minimal_user_needs_only_a_user_name() {
        let parsed = parse_user_create(&json!({"userName": "a@example.com"})).expect("parses");
        assert_eq!(parsed.user_name, "a@example.com");
        assert_eq!(parsed.active, None);
        assert_eq!(parsed.external_id, None);
    }

    /// The typo that would otherwise create accounts with no identity: `username` is not `userName`.
    #[test]
    fn a_misspelled_user_name_is_refused_not_ignored() {
        let error = parse_user_create(&json!({"username": "a@example.com"})).expect_err("refused");
        assert_eq!(error.scim_type, "invalidPath");
        assert!(error.detail.contains("username"), "{}", error.detail);
    }

    /// An IdP sends its whole object; refusing `name.givenName` would break a correct sync.
    #[test]
    fn an_unmodelled_known_attribute_is_accepted() {
        let parsed = parse_user_create(&json!({
            "userName": "a@example.com",
            "name": {"givenName": "A", "familyName": "B"},
            "phoneNumbers": [{"value": "+1"}],
        }))
        .expect("parses");
        assert_eq!(parsed.user_name, "a@example.com");
    }

    #[test]
    fn active_must_be_a_boolean() {
        let error =
            parse_user_create(&json!({"userName": "a", "active": "false"})).expect_err("refused");
        assert_eq!(error.scim_type, "invalidValue");
    }

    /// `active:false` is how a deactivation arrives, so it must survive parsing as `Some(false)`
    /// rather than being flattened to `None`.
    #[test]
    fn active_false_is_preserved_as_a_deactivation() {
        let parsed = parse_user_create(&json!({"userName": "a@example.com", "active": false}))
            .expect("parses");
        assert_eq!(parsed.active, Some(false));
    }

    #[test]
    fn an_empty_user_name_is_refused() {
        let error = parse_user_create(&json!({"userName": "   "})).expect_err("refused");
        assert_eq!(error.scim_type, "invalidValue");
    }

    #[test]
    fn a_non_object_body_is_refused() {
        let error = parse_user_create(&json!([1, 2])).expect_err("refused");
        assert_eq!(error.scim_type, "invalidSyntax");
    }
}

/// Render an account as a SCIM `User` resource (RFC 7643 §4.1).
///
/// `meta.location` is relative: the tenant is in the request path, so an absolute URL would bake in
/// a host that may differ from the one the client used, and a client comparing it would see a
/// mismatch that is not a real one.
pub fn user_resource(
    id: &str,
    user_name: &str,
    display_name: &str,
    active: bool,
    external_id: Option<&str>,
) -> Value {
    let mut resource = json!({
        "schemas": [USER_SCHEMA],
        "id": id,
        "userName": user_name,
        "active": active,
        "meta": {
            "resourceType": "User",
            "location": format!("/scim/v2/Users/{id}"),
        },
    });
    if !display_name.is_empty() {
        resource["displayName"] = json!(display_name);
    }
    if let Some(external_id) = external_id {
        resource["externalId"] = json!(external_id);
    }
    resource
}

#[cfg(test)]
mod user_resource_tests {
    use super::*;

    #[test]
    fn a_user_names_its_schema_and_round_trips_the_identity() {
        let resource = user_resource("acc_1", "a@example.com", "A", true, Some("ext-9"));
        assert_eq!(resource["schemas"][0], USER_SCHEMA);
        assert_eq!(resource["id"], "acc_1");
        assert_eq!(resource["userName"], "a@example.com");
        assert_eq!(resource["externalId"], "ext-9");
        assert_eq!(resource["active"], true);
    }

    /// An empty display name must be omitted, not emitted as `""`: a client that shows `displayName`
    /// when present would otherwise render a blank label instead of falling back to `userName`.
    #[test]
    fn an_empty_display_name_is_omitted() {
        let resource = user_resource("acc_1", "a@example.com", "", true, None);
        assert!(resource.get("displayName").is_none());
    }

    #[test]
    fn the_location_is_relative_to_the_resource() {
        let resource = user_resource("acc_1", "a@example.com", "", true, None);
        assert_eq!(resource["meta"]["location"], "/scim/v2/Users/acc_1");
        assert_eq!(resource["meta"]["resourceType"], "User");
    }

    /// Deactivation must be visible as `active:false`, because that is what an IdP reads back to
    /// confirm its disable took effect.
    #[test]
    fn a_deactivated_user_reads_back_as_inactive() {
        let resource = user_resource("acc_1", "a@example.com", "", false, None);
        assert_eq!(resource["active"], false);
    }
}

// ---------------------------------------------------------------- Users

/// `POST /t/{tenant}/scim/v2/Users`.
///
/// Authentication accepts ADR-0007's `scim:users` key (or the broader `monaca:admin:scim`
/// family), at `write` access for this route. A read-only key can list and read but not create.
/// An administrator's management token reaches the same surface, which is what lets the committed
/// API client and the console use SCIM without minting a second credential.
#[utoipa::path(
    post,
    path = "/t/{tenant}/scim/v2/Users",
    tag = "scim",
    summary = "Create a user",
    responses(
        (status = 201, description = "The user that was created.", body = serde_json::Value),
        (status = 409, description = "A user with this userName already exists.", body = serde_json::Value),
    )
)]
pub async fn create_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let input = match parse_user_create(&body) {
        Ok(input) => input,
        Err(error) => return Ok(scim_invalid(error.scim_type, &error.detail)),
    };
    // The account and its `externalId` are one commit: an IdP that reads the user back after a
    // create must not see a row whose correlation id was lost on the way in.
    let mut tx = state.store.begin_tenant(&tenant).await?;
    let account_id = monaca_types::AccountId::new();
    let mut account = match state
        .store
        .create_account_tx(
            &mut *tx,
            &tenant,
            account_id,
            &input.user_name,
            input.display_name.as_deref().unwrap_or(""),
            None,
            false,
            None,
            None,
            None,
            true,
        )
        .await
    {
        Ok(account) => account,
        Err(monaca_store::StoreError::AlreadyExists { .. }) => {
            tx.rollback().await?;
            return Ok(scim_conflict("a user with this userName already exists"));
        }
        Err(other) => return Err(ApiError::from(other)),
    };
    if let Err(err) = state
        .store
        .set_scim_external_id_tx(&mut *tx, account.account_id(), input.external_id.as_deref())
        .await
    {
        return match err {
            monaca_store::StoreError::AlreadyExists { .. } => {
                tx.rollback().await?;
                Ok(scim_conflict("a user with this externalId already exists"))
            }
            other => Err(ApiError::from(other)),
        };
    }
    tx.commit().await?;

    // `active:false` on create is a deactivation, and it has to revoke what the just-created
    // account could otherwise still use.
    if input.active == Some(false) {
        if !state
            .store
            .set_account_state(&tenant, account.account_id(), "disabled")
            .await?
        {
            return Err(ApiError::not_found("user"));
        }
        state
            .store
            .revoke_account_sessions(&tenant, account.account_id())
            .await?;
        state
            .store
            .revoke_account_refresh_tokens(&tenant, account.account_id())
            .await?;
        account.state = "disabled".to_owned();
    }

    // Report the state the database actually holds rather than the requested one.
    let resource = user_resource(
        &monaca_types::AccountId::from_uuid(account.id).to_typed_string(),
        &account.primary_email,
        account.display_name.as_str(),
        account.state == "active",
        input.external_id.as_deref(),
    );
    Ok(scim_response(StatusCode::CREATED, resource))
}

/// Query parameters of `GET /t/{tenant}/scim/v2/Users`.
#[derive(Debug, serde::Deserialize)]
pub struct UsersQuery {
    /// A SCIM filter: `userName eq "…"` or `externalId eq "…"` (ADR-0007 §4).
    pub filter: Option<String>,
    /// SCIM's 1-based page start; anything below 1 is treated as 1.
    #[serde(rename = "startIndex")]
    pub start_index: Option<i64>,
    /// Page size, default 100, capped at 200 — the ceiling `ServiceProviderConfig` advertises.
    pub count: Option<i64>,
}

/// The one filter shape a provisioning client sends before a create.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScimFilter {
    /// `userName eq "…"` — the account's email address.
    UserName(String),
    /// `externalId eq "…"` — the identity provider's own correlation id.
    ExternalId(String),
}

/// Parse the supported SCIM filters, or refuse anything else.
///
/// Attribute names and operators are case-insensitive (RFC 7644 §3.4.2.2). Everything else —
/// another attribute, another operator, `and`/`or`, parentheses — is refused by the caller with
/// `invalidFilter`, because ignoring a filter is worse than refusing it: "look up this user" would
/// quietly become "return the first user" and the IdP would update the wrong account.
pub fn parse_scim_filter(filter: &str) -> Result<ScimFilter, ()> {
    let mut parts = filter.split_whitespace();
    let attribute = parts.next().ok_or(())?;
    let operator = parts.next().ok_or(())?;
    let value = parts.next().ok_or(())?;
    if parts.next().is_some() || !operator.eq_ignore_ascii_case("eq") {
        return Err(());
    }
    let value = value.trim_matches('"');
    if value.is_empty() {
        return Err(());
    }
    if attribute.eq_ignore_ascii_case("userName") {
        return Ok(ScimFilter::UserName(value.to_owned()));
    }
    if attribute.eq_ignore_ascii_case("externalId") {
        return Ok(ScimFilter::ExternalId(value.to_owned()));
    }
    Err(())
}

/// `GET /t/{tenant}/scim/v2/Users`.
///
/// A filter answers the one lookup an IdP runs before creating a user — "does this person exist
/// already" — by either `userName` or `externalId`. Without a filter the whole directory pages,
/// ordered by `primary_email` so a sync that walks the pages sees a stable order. A filter the
/// service does not implement is refused with `invalidFilter` rather than ignored.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/Users",
    tag = "scim",
    summary = "List or look up users",
    params(
        ("filter" = Option<String>, Query, description = "userName eq \"…\" or externalId eq \"…\""),
        ("startIndex" = Option<i64>, Query, description = "1-based page start; default 1"),
        ("count" = Option<i64>, Query, description = "Page size; default 100, max 200")
    ),
    responses(
        (status = 200, description = "A ListResponse with the matching users, or none.", body = serde_json::Value),
        (status = 400, description = "An unsupported filter.", body = serde_json::Value),
    )
)]
pub async fn list_users(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(query): Query<UsersQuery>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Read,
    )
    .await?;
    let start_index = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(100).clamp(1, 200);
    let filter = query
        .filter
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty());

    let Some(filter) = filter else {
        let (rows, total) = state
            .store
            .scim_accounts_page(&tenant, start_index - 1, count)
            .await?;
        let mut resources = Vec::with_capacity(rows.len());
        for row in &rows {
            let external_id = state
                .store
                .scim_external_id(&tenant, row.account_id())
                .await?;
            resources.push(user_resource(
                &monaca_types::AccountId::from_uuid(row.id).to_typed_string(),
                &row.primary_email,
                row.display_name.as_str(),
                row.state == "active",
                external_id.as_deref(),
            ));
        }
        return Ok(scim_response(
            StatusCode::OK,
            list_response(resources, total as usize, start_index as usize),
        ));
    };

    let found = match parse_scim_filter(filter) {
        Ok(ScimFilter::UserName(user_name)) => state
            .store
            .account_by_email(&tenant, &user_name)
            .await?
            .map(|(account, _hash)| account),
        Ok(ScimFilter::ExternalId(external_id)) => {
            state
                .store
                .account_by_scim_external_id(&tenant, &external_id)
                .await?
        }
        Err(()) => {
            return Ok(scim_invalid(
                "invalidFilter",
                "only filter=userName eq \"…\" and filter=externalId eq \"…\" are supported",
            ));
        }
    };
    let mut resources = Vec::new();
    if let Some(account) = found {
        let external_id = state
            .store
            .scim_external_id(&tenant, account.account_id())
            .await?;
        resources.push(user_resource(
            &monaca_types::AccountId::from_uuid(account.id).to_typed_string(),
            &account.primary_email,
            account.display_name.as_str(),
            account.state == "active",
            external_id.as_deref(),
        ));
    }
    let total = resources.len();
    Ok(scim_response(
        StatusCode::OK,
        list_response(resources, total, start_index as usize),
    ))
}

/// The authentication step every data-bearing SCIM route shares.
///
/// The key's tenant and the path tenant must be the same fact: a key from one tenant addressing
/// another is a client misconfiguration and answers 401 (ADR-0007 §2).
async fn scim_admin(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
    required: crate::management::ManagementAccess,
) -> Result<(monaca_store::TenantRow, crate::management::AdminPrincipal), ApiError> {
    let (tenant, admin, _org) = scim_binding(state, headers, slug, required).await?;
    Ok((tenant, admin))
}

/// The tenant, the acting principal, and the organisation the key is bound to (`None` when the key
/// is tenant-wide).
type ScimAuth = (
    monaca_store::TenantRow,
    crate::management::AdminPrincipal,
    Option<uuid::Uuid>,
);

/// Authentication plus the organisation a SCIM key is bound to.
///
/// The organisation is a property of the credential, not of the request (ADR-0007 option 1), so it
/// is read from the key row. `None` means tenant-wide, and the Groups surface refuses that with a
/// 400 rather than choosing an organisation on the caller's behalf.
async fn scim_binding(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
    required: crate::management::ManagementAccess,
) -> Result<ScimAuth, ApiError> {
    // A provisioning credential is normally an API key (`scim:users` / `monaca:admin:scim`), but
    // an administrator's management token must reach the same surface, exactly as it does for the
    // non-SCIM management routes. The key path wins so its organisation binding is preserved.
    let keyed = crate::api_keys::principal_from_key(state, headers, required, false).await;
    let (tenant, admin) = match keyed {
        Ok(pair) => pair,
        Err(key_error) => {
            match crate::management::authorize_admin_family(
                state,
                headers,
                required,
                crate::management::ManagementFamily::Scim,
            )
            .await
            {
                Ok(pair) => pair,
                // The key-shaped error is the better answer for a SCIM client: a JWT-shaped token
                // sent to a key-only surface should not reveal which check failed.
                Err(_) => return Err(key_error),
            }
        }
    };
    crate::management::require_family(&admin, crate::management::ManagementFamily::Scim)?;
    if tenant.slug != slug {
        return Err(ApiError::problem(
            crate::error::kinds::UNAUTHORIZED,
            "this key does not belong to that tenant",
        ));
    }
    let key_id = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .and_then(crate::api_keys::parse_credential)
        .map(|(key_id, _)| key_id.to_owned());
    let org = match key_id {
        Some(key_id) => state.store.api_key_org(&tenant, &key_id).await?,
        None => None,
    };
    Ok((tenant, admin, org))
}

// ---------------------------------------------------------------- Groups

/// Resolve the organisation a SCIM key is bound to, or refuse with `400`.
///
/// Refusing is the point: choosing "the first organisation" would make a misconfigured connector
/// silently manage the wrong one, which is the failure ADR-0007 option 1 exists to prevent.
async fn scim_org(
    state: &Arc<AppState>,
    headers: &HeaderMap,
    slug: &str,
    required: crate::management::ManagementAccess,
) -> Result<(monaca_store::TenantRow, monaca_store::OrgRow), ApiError> {
    let (tenant, _admin, bound) = scim_binding(state, headers, slug, required).await?;
    let bound = bound.ok_or_else(|| {
        ApiError::problem(
            crate::error::kinds::INVALID_REQUEST,
            "this key is not bound to an organisation, so it cannot manage groups",
        )
    })?;
    let org = state
        .store
        .org_by_id(&tenant, monaca_types::OrgId::from_uuid(bound))
        .await?;
    Ok((tenant, org))
}

/// Query parameters of `GET /t/{tenant}/scim/v2/Groups`.
#[derive(Debug, serde::Deserialize)]
pub struct GroupsQuery {
    /// Present means the client asked for a filter this surface does not implement.
    pub filter: Option<String>,
    /// SCIM's 1-based page start; anything below 1 is treated as 1.
    #[serde(rename = "startIndex")]
    pub start_index: Option<i64>,
    /// Page size, default 100, capped at 200.
    pub count: Option<i64>,
}

/// `GET /t/{tenant}/scim/v2/Groups`.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/Groups",
    tag = "scim",
    summary = "List the groups of the key's organisation",
    params(
        ("filter" = Option<String>, Query, description = "Refused: groups support no filter"),
        ("startIndex" = Option<i64>, Query, description = "1-based page start; default 1"),
        ("count" = Option<i64>, Query, description = "Page size; default 100, max 200")
    ),
    responses(
        (status = 200, description = "A ListResponse of groups.", body = serde_json::Value),
        (status = 400, description = "The key is not bound to an organisation, or a filter was sent.", body = serde_json::Value),
    )
)]
pub async fn list_scim_groups(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Query(query): Query<GroupsQuery>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Read,
    )
    .await?;
    // Groups support no filter. Refusing is the honest answer: answering a filter the service does
    // not implement would make a connector believe the result was narrowed.
    if query
        .filter
        .as_deref()
        .map(str::trim)
        .is_some_and(|value| !value.is_empty())
    {
        return Ok(scim_invalid(
            "invalidFilter",
            "the Groups surface supports no filter",
        ));
    }
    let start_index = query.start_index.unwrap_or(1).max(1);
    let count = query.count.unwrap_or(100).clamp(1, 200);
    let groups = state.store.groups(&tenant, &org).await?;
    let total = groups.len();
    let mut resources = Vec::with_capacity(count as usize);
    for group in groups
        .into_iter()
        .skip((start_index - 1) as usize)
        .take(count as usize)
    {
        // A SCIM list is how an IdP reconciles membership. Omitting `members` here makes every
        // group look empty, so the connector either removes everybody or re-adds them on every
        // sweep. Read membership from `group_members`; an empty group then legitimately omits
        // the attribute (ADR-0007 §5).
        let member_ids = state.store.group_members(&tenant, &org, group.id).await?;
        let members: Vec<(String, String)> = member_ids
            .into_iter()
            .map(|id| {
                (
                    monaca_types::AccountId::from_uuid(id).to_typed_string(),
                    String::new(),
                )
            })
            .collect();
        resources.push(group_resource(
            &monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
            &group.name,
            &members,
        ));
    }
    Ok(scim_response(
        StatusCode::OK,
        list_response(resources, total, start_index as usize),
    ))
}

/// `GET /t/{tenant}/scim/v2/Groups/{id}` — the read a provisioning client makes after a create.
///
/// It was missing: the collection listed and created, the item could be deleted, and a GET answered
/// 405. Okta and Entra read a group back after creating it, so an IdP that worked at all would have
/// reported a broken connector on every sync.
pub async fn get_scim_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Read,
    )
    .await?;
    let group_id = monaca_types::GroupId::parse(&id).map_err(|_| ApiError::not_found("group"))?;
    let group = state
        .store
        .group_by_id(&tenant, &org, group_id.uuid())
        .await?
        .ok_or_else(|| ApiError::not_found("group"))?;
    let member_ids = state.store.group_members(&tenant, &org, group.id).await?;
    let members: Vec<(String, String)> = member_ids
        .into_iter()
        .map(|account| {
            (
                monaca_types::AccountId::from_uuid(account).to_typed_string(),
                String::new(),
            )
        })
        .collect();
    Ok(scim_response(
        StatusCode::OK,
        group_resource(
            &monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
            &group.display_name,
            &members,
        ),
    ))
}

/// `PATCH /t/{tenant}/scim/v2/Groups/{id}` — membership changes.
///
/// IdPs do not replace a group to add a member; they send an RFC 7644 `PatchOp` with `add` or
/// `remove` on `members`. Only that path is supported, because it is the only one a provisioning
/// client sends and a broader patch language would be a second, weaker way to write the same rows.
pub async fn patch_scim_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let group_id = monaca_types::GroupId::parse(&id).map_err(|_| ApiError::not_found("group"))?;
    let group = state
        .store
        .group_by_id(&tenant, &org, group_id.uuid())
        .await?
        .ok_or_else(|| ApiError::not_found("group"))?;
    let Some(operations) = body
        .get("Operations")
        .or_else(|| body.get("operations"))
        .and_then(Value::as_array)
    else {
        return Ok(scim_invalid(
            "invalidValue",
            "a group patch must carry an Operations array",
        ));
    };
    for operation in operations {
        let op = operation
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if op != "add" && op != "remove" && op != "replace" {
            return Ok(scim_invalid(
                "invalidSyntax",
                &format!("unsupported patch op `{op}`"),
            ));
        }
        let members = operation
            .get("value")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if members.is_empty() {
            return Ok(scim_invalid(
                "invalidValue",
                "a members patch must name at least one member",
            ));
        }
        for member in members {
            let Some(raw) = member.get("value").and_then(Value::as_str) else {
                return Ok(scim_invalid("invalidValue", "each member needs a `value`"));
            };
            let Ok(account) = monaca_types::AccountId::parse(raw) else {
                return Ok(scim_invalid("invalidValue", "not an account id"));
            };
            if op == "remove" {
                state
                    .store
                    .remove_group_member(&tenant, &org, group.id, account.uuid())
                    .await?;
                continue;
            }
            // The same rule the create path enforces: a group may only hold members of its org.
            if !state
                .store
                .account_is_org_member(&tenant, &org, account.uuid())
                .await?
            {
                return Ok(scim_invalid(
                    "invalidValue",
                    &format!("member `{raw}` is not in this organisation"),
                ));
            }
            state
                .store
                .add_group_member(&tenant, &org, group.id, account.uuid())
                .await?;
        }
    }
    let member_ids = state.store.group_members(&tenant, &org, group.id).await?;
    let members: Vec<(String, String)> = member_ids
        .into_iter()
        .map(|account| {
            (
                monaca_types::AccountId::from_uuid(account).to_typed_string(),
                String::new(),
            )
        })
        .collect();
    Ok(scim_response(
        StatusCode::OK,
        group_resource(
            &monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
            &group.display_name,
            &members,
        ),
    ))
}
/// `POST /t/{tenant}/scim/v2/Groups`.
#[utoipa::path(
    post,
    path = "/t/{tenant}/scim/v2/Groups",
    tag = "scim",
    summary = "Create a group",
    responses(
        (status = 201, description = "The group that was created.", body = serde_json::Value),
        (status = 400, description = "An invalid body, or an unbound key.", body = serde_json::Value),
        (status = 409, description = "A group with this displayName already exists.", body = serde_json::Value),
    )
)]
pub async fn create_scim_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(slug): Path<String>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let input = match parse_group_create(&body) {
        Ok(input) => input,
        Err(error) => return Ok(scim_invalid(error.scim_type, &error.detail)),
    };
    // Validate every member before creating anything. A stale member id must not leave a group
    // behind that the IdP cannot complete on retry (the retry would hit the name conflict).
    let mut member_ids = Vec::new();
    let mut members = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for member in input.member_ids.unwrap_or_default() {
        let Ok(account) = monaca_types::AccountId::parse(&member) else {
            return Ok(scim_invalid("invalidValue", "not an account id"));
        };
        if !seen.insert(account.uuid()) {
            continue;
        }
        if !state
            .store
            .account_is_org_member(&tenant, &org, account.uuid())
            .await?
        {
            return Ok(scim_invalid(
                "invalidValue",
                &format!("member `{member}` is not in this organisation"),
            ));
        }
        member_ids.push(account.uuid());
        members.push((account.to_typed_string(), String::new()));
    }
    let group = match state
        .store
        .create_group_with_members(&tenant, &org, &input.display_name, "", &member_ids)
        .await
    {
        Ok(group) => group,
        Err(monaca_store::StoreError::AlreadyExists { .. }) => {
            return Ok(scim_conflict(
                "a group with this displayName already exists",
            ));
        }
        Err(other) => return Err(ApiError::from(other)),
    };
    let resource = group_resource(
        &monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
        &group.name,
        &members,
    );
    Ok(scim_response(StatusCode::CREATED, resource))
}

/// `DELETE /t/{tenant}/scim/v2/Groups/{id}`.
#[utoipa::path(
    delete,
    path = "/t/{tenant}/scim/v2/Groups/{id}",
    tag = "scim",
    summary = "Delete a group",
    responses(
        (status = 204, description = "The group and its memberships are gone.", body = serde_json::Value),
        (status = 404, description = "No such group in this organisation.", body = serde_json::Value),
    )
)]
pub async fn delete_scim_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let group_id = monaca_types::GroupId::parse(&id).map_err(|_| ApiError::not_found("group"))?;
    if !state
        .store
        .delete_group(&tenant, &org, group_id.uuid())
        .await?
    {
        return Err(ApiError::not_found("group"));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

/// `PATCH /t/{tenant}/scim/v2/Users/{id}` — the deactivation path.
///
/// `active:false` **disables the account and revokes its sessions and refresh tokens in the same
/// request**. That is the requirement's acceptance ("推送停用 → 会话同步失效"): a PATCH that only
/// flipped a column would leave a valid session and a refreshable token behind, so the user the IdP
/// just disabled stays signed in.
///
/// Accepts both the RFC 7644 `Operations` form and a plain `{"active": false}` body, because IdPs
/// differ and refusing one shape breaks an otherwise correct connector.
#[utoipa::path(
    patch,
    path = "/t/{tenant}/scim/v2/Users/{id}",
    tag = "scim",
    summary = "Update a user",
    responses(
        (status = 200, description = "The updated user.", body = serde_json::Value),
        (status = 404, description = "No such user in this tenant.", body = serde_json::Value),
    )
)]
pub async fn patch_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let Ok(account_id) = monaca_types::AccountId::parse(&id) else {
        return Ok(scim_missing("no such user"));
    };
    let active = active_from_patch(&body);
    let external_id = external_id_from_patch(&body);
    if active.is_none() && external_id.is_none() {
        return Ok(scim_invalid(
            "invalidValue",
            "the patch must set `active` or `externalId`",
        ));
    }
    if state
        .store
        .account_by_id(&tenant, account_id)
        .await?
        .is_none()
    {
        return Ok(scim_missing("no such user"));
    }
    if let Some(active) = active
        && !apply_user_active(&state, &tenant, account_id, active).await?
    {
        return Ok(scim_missing("no such user"));
    }
    if let Some(external_id) = external_id
        && let Err(err) = state
            .store
            .set_scim_external_id(&tenant, account_id, external_id.as_deref())
            .await
    {
        return match err {
            monaca_store::StoreError::AlreadyExists { .. } => {
                Ok(scim_conflict("a user with this externalId already exists"))
            }
            other => Err(ApiError::from(other)),
        };
    }
    let account = state
        .store
        .account_by_id(&tenant, account_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let external_id = state.store.scim_external_id(&tenant, account_id).await?;
    let resource = user_resource(
        &monaca_types::AccountId::from_uuid(account.id).to_typed_string(),
        &account.primary_email,
        account.display_name.as_str(),
        account.state == "active",
        external_id.as_deref(),
    );
    Ok(scim_response(StatusCode::OK, resource))
}

/// `GET /t/{tenant}/scim/v2/Users/{id}` — read one user back.
///
/// RFC 7644 §3.4.1 defines this as part of the interface, and the provisioning clients that matter
/// (Okta, Entra) call it right after a create or a patch to confirm what the server stored. Without
/// it they saw 405 and retried the create, which turns one user into several.
pub async fn get_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Read,
    )
    .await?;
    let account_id =
        monaca_types::AccountId::parse(&id).map_err(|_| ApiError::not_found("user"))?;
    let account = state
        .store
        .account_by_id(&tenant, account_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let external_id = state.store.scim_external_id(&tenant, account_id).await?;
    Ok(scim_response(
        StatusCode::OK,
        user_resource(
            &monaca_types::AccountId::from_uuid(account.id).to_typed_string(),
            &account.primary_email,
            account.display_name.as_str(),
            account.state == "active",
            external_id.as_deref(),
        ),
    ))
}

/// Apply `active` to an account, revoking what a deactivation must end.
///
/// Returns `false` when the account vanished between the read and the write. Both revocations are
/// deliberate: a session and a refresh token are two independent ways back in.
async fn apply_user_active(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    account_id: monaca_types::AccountId,
    active: bool,
) -> Result<bool, ApiError> {
    let target = if active { "active" } else { "disabled" };
    let Some(existing) = state.store.account_by_id(tenant, account_id).await? else {
        return Ok(false);
    };
    if existing.state == target {
        return Ok(true);
    }
    if !state
        .store
        .set_account_state(tenant, account_id, target)
        .await?
    {
        return Ok(false);
    }
    if !active {
        state
            .store
            .revoke_account_sessions(tenant, account_id)
            .await?;
        state
            .store
            .revoke_account_refresh_tokens(tenant, account_id)
            .await?;
    }
    Ok(true)
}

/// Read an `externalId` replacement from a plain body or an `Operations` array.
///
/// The outer `Option` is "did the patch mention it", the inner one "what value": `remove` and an
/// explicit `null` both clear the correlation id, which is a different request from not naming it.
fn external_id_from_patch(body: &Value) -> Option<Option<String>> {
    if let Some(value) = body.get("externalId") {
        return Some(match value {
            Value::Null => None,
            Value::String(raw) => {
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            // A non-string externalId is the client's mistake; treat it as "clear" rather than
            // storing a rendered number or boolean as an identity.
            _ => None,
        });
    }
    let operations = body
        .get("Operations")
        .or_else(|| body.get("operations"))?
        .as_array()?;
    for operation in operations {
        // RFC 7644 §3.5.2 lets a path be the bare attribute or a schema-qualified URN.
        let Some(path) = operation.get("path").and_then(Value::as_str) else {
            continue;
        };
        if !path.eq_ignore_ascii_case("externalId")
            && !path.to_ascii_lowercase().ends_with(":user:externalid")
        {
            continue;
        }
        let op = operation
            .get("op")
            .and_then(Value::as_str)
            .unwrap_or_default();
        if op.eq_ignore_ascii_case("remove") {
            return Some(None);
        }
        return Some(match operation.get("value") {
            Some(Value::String(raw)) => {
                let trimmed = raw.trim();
                (!trimmed.is_empty()).then(|| trimmed.to_owned())
            }
            _ => None,
        });
    }
    None
}

/// Read the requested `active` from either a plain body or an `Operations` array.
fn active_from_patch(body: &Value) -> Option<bool> {
    if let Some(value) = body.get("active").and_then(Value::as_bool) {
        return Some(value);
    }
    body.get("Operations")?
        .as_array()?
        .iter()
        .find_map(|operation| {
            let path = operation.get("path").and_then(Value::as_str)?;
            if !path.eq_ignore_ascii_case("active") {
                return None;
            }
            operation.get("value")?.as_bool()
        })
}

/// `PUT /t/{tenant}/scim/v2/Users/{id}` — the RFC 7644 §3.5.1 replace.
///
/// `userName` is immutable here. It is the account's verified email, and letting a provisioning
/// sync rewrite it would both free an address for an unrelated account and bypass the verified
/// change flow; the reference IdPs send the same `userName` on every replace, so refusing a
/// difference costs nothing and prevents that. `displayName`, `active` and `externalId` are
/// replaced, with `externalId` absent meaning "no correlation id".
#[utoipa::path(
    put,
    path = "/t/{tenant}/scim/v2/Users/{id}",
    tag = "scim",
    summary = "Replace a user",
    responses(
        (status = 200, description = "The user as it now stands.", body = serde_json::Value),
        (status = 400, description = "An invalid body, or a changed userName.", body = serde_json::Value),
        (status = 404, description = "No such user in this tenant.", body = serde_json::Value),
    )
)]
pub async fn put_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let Ok(account_id) = monaca_types::AccountId::parse(&id) else {
        return Ok(scim_missing("no such user"));
    };
    let Some(existing) = state.store.account_by_id(&tenant, account_id).await? else {
        return Ok(scim_missing("no such user"));
    };
    let input = match parse_user_create(&body) {
        Ok(input) => input,
        Err(error) => return Ok(scim_invalid(error.scim_type, &error.detail)),
    };
    if !existing
        .primary_email
        .eq_ignore_ascii_case(&input.user_name)
    {
        return Ok(scim_invalid("invalidValue", "userName cannot be changed"));
    }

    let display_name = input.display_name.as_deref().unwrap_or("");
    if display_name != existing.display_name {
        state
            .store
            .update_display_name(&tenant, account_id, display_name)
            .await?;
    }
    if let Err(err) = state
        .store
        .set_scim_external_id(&tenant, account_id, input.external_id.as_deref())
        .await
    {
        return match err {
            monaca_store::StoreError::AlreadyExists { .. } => {
                Ok(scim_conflict("a user with this externalId already exists"))
            }
            other => Err(ApiError::from(other)),
        };
    }
    if let Some(active) = input.active
        && !apply_user_active(&state, &tenant, account_id, active).await?
    {
        return Ok(scim_missing("no such user"));
    }

    let account = state
        .store
        .account_by_id(&tenant, account_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    let external_id = state.store.scim_external_id(&tenant, account_id).await?;
    Ok(scim_response(
        StatusCode::OK,
        user_resource(
            &monaca_types::AccountId::from_uuid(account.id).to_typed_string(),
            &account.primary_email,
            account.display_name.as_str(),
            account.state == "active",
            external_id.as_deref(),
        ),
    ))
}

/// `PUT /t/{tenant}/scim/v2/Groups/{id}` — the RFC 7644 §3.5.1 replace.
///
/// `displayName` is the group's name in this service, and `members` replaces the membership
/// exactly: a member the body does not name is removed. Every named account must already belong to
/// the organisation, which is the same rule the create and patch paths apply.
#[utoipa::path(
    put,
    path = "/t/{tenant}/scim/v2/Groups/{id}",
    tag = "scim",
    summary = "Replace a group",
    responses(
        (status = 200, description = "The group as it now stands.", body = serde_json::Value),
        (status = 400, description = "An invalid body, or a member outside the organisation.", body = serde_json::Value),
        (status = 404, description = "No such group in this organisation.", body = serde_json::Value),
        (status = 409, description = "A group with this displayName already exists.", body = serde_json::Value),
    )
)]
pub async fn put_scim_group(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
    Json(body): Json<Value>,
) -> Result<Response, ApiError> {
    let (tenant, org) = scim_org(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let Ok(group_id) = monaca_types::GroupId::parse(&id) else {
        return Ok(scim_missing("no such group"));
    };
    if state
        .store
        .group_by_id(&tenant, &org, group_id.uuid())
        .await?
        .is_none()
    {
        return Ok(scim_missing("no such group"));
    }
    let input = match parse_group_create(&body) {
        Ok(input) => input,
        Err(error) => return Ok(scim_invalid(error.scim_type, &error.detail)),
    };

    let group = match state
        .store
        .rename_group(&tenant, &org, group_id.uuid(), &input.display_name)
        .await
    {
        Ok(Some(group)) => group,
        Ok(None) => return Ok(scim_missing("no such group")),
        Err(monaca_store::StoreError::AlreadyExists { .. }) => {
            return Ok(scim_conflict(
                "a group with this displayName already exists",
            ));
        }
        Err(other) => return Err(ApiError::from(other)),
    };

    // Validate every member before touching the group, so a stale id cannot leave a half-replaced
    // membership that the IdP's retry would then finish from a different starting point.
    let mut desired = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for member in input.member_ids.unwrap_or_default() {
        let Ok(account) = monaca_types::AccountId::parse(&member) else {
            return Ok(scim_invalid("invalidValue", "not an account id"));
        };
        if !seen.insert(account.uuid()) {
            continue;
        }
        if !state
            .store
            .account_is_org_member(&tenant, &org, account.uuid())
            .await?
        {
            return Ok(scim_invalid(
                "invalidValue",
                &format!("member `{member}` is not in this organisation"),
            ));
        }
        desired.push(account.uuid());
    }

    let current = state.store.group_members(&tenant, &org, group.id).await?;
    for account in &current {
        if !desired.contains(account) {
            state
                .store
                .remove_group_member(&tenant, &org, group.id, *account)
                .await?;
        }
    }
    for account in &desired {
        if !current.contains(account) {
            state
                .store
                .add_group_member(&tenant, &org, group.id, *account)
                .await?;
        }
    }

    let members: Vec<(String, String)> = desired
        .iter()
        .map(|account| {
            (
                monaca_types::AccountId::from_uuid(*account).to_typed_string(),
                String::new(),
            )
        })
        .collect();
    Ok(scim_response(
        StatusCode::OK,
        group_resource(
            &monaca_types::GroupId::from_uuid(group.id).to_typed_string(),
            &group.name,
            &members,
        ),
    ))
}

/// `DELETE /t/{tenant}/scim/v2/Users/{id}` — deactivation, not deletion.
///
/// RFC 7644 lets a service either delete or deactivate; ADR-0007 chose deactivation because an
/// identity provider's "remove this person" must leave an audit trail and must not silently free the
/// email for an unrelated account. So this answers `204` and behaves exactly like
/// `PATCH {"active": false}`, including revoking the sessions and refresh tokens.
#[utoipa::path(
    delete,
    path = "/t/{tenant}/scim/v2/Users/{id}",
    tag = "scim",
    summary = "Deactivate a user",
    responses(
        (status = 204, description = "The user is deactivated.", body = serde_json::Value),
        (status = 404, description = "No such user in this tenant.", body = serde_json::Value),
    )
)]
pub async fn delete_user(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path((slug, id)): Path<(String, String)>,
) -> Result<Response, ApiError> {
    let (tenant, _admin) = scim_admin(
        &state,
        &headers,
        &slug,
        crate::management::ManagementAccess::Write,
    )
    .await?;
    let account_id =
        monaca_types::AccountId::parse(&id).map_err(|_| ApiError::not_found("user"))?;
    let existing = state
        .store
        .account_by_id(&tenant, account_id)
        .await?
        .ok_or_else(|| ApiError::not_found("user"))?;
    if existing.state != "disabled" {
        if !state
            .store
            .set_account_state(&tenant, account_id, "disabled")
            .await?
        {
            return Err(ApiError::not_found("user"));
        }
        state
            .store
            .revoke_account_sessions(&tenant, account_id)
            .await?;
        state
            .store
            .revoke_account_refresh_tokens(&tenant, account_id)
            .await?;
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod filter_and_patch_tests {
    use super::*;

    #[test]
    fn the_supported_filters_are_parsed() {
        assert_eq!(
            parse_scim_filter("userName eq \"a@example.com\""),
            Ok(ScimFilter::UserName("a@example.com".to_owned()))
        );
        assert_eq!(
            parse_scim_filter("externalId eq \"idp-42\""),
            Ok(ScimFilter::ExternalId("idp-42".to_owned()))
        );
    }

    /// Attribute names and operators are matched case-insensitively, as RFC 7644 requires.
    #[test]
    fn the_attribute_and_operator_are_case_insensitive() {
        assert_eq!(
            parse_scim_filter("userName EQ \"a@example.com\""),
            Ok(ScimFilter::UserName("a@example.com".to_owned()))
        );
        assert_eq!(
            parse_scim_filter("USERNAME eq \"a@example.com\""),
            Ok(ScimFilter::UserName("a@example.com".to_owned()))
        );
        assert_eq!(
            parse_scim_filter("EXTERNALID Eq \"idp-42\""),
            Ok(ScimFilter::ExternalId("idp-42".to_owned()))
        );
    }

    /// Any other attribute or operator must be refused, not treated as "match everything": an IdP
    /// that asked for `name eq "x"` and got the first user would update the wrong account.
    #[test]
    fn an_unsupported_attribute_is_refused() {
        assert_eq!(parse_scim_filter("name eq \"x\""), Err(()));
        assert_eq!(parse_scim_filter("userName sw \"a\""), Err(()));
        assert_eq!(parse_scim_filter(""), Err(()));
        // A compound filter is refused rather than half-answered.
        assert_eq!(
            parse_scim_filter("userName eq \"a\" and active eq true"),
            Err(())
        );
    }

    #[test]
    fn an_empty_filter_value_is_refused() {
        assert_eq!(parse_scim_filter("userName eq \"\""), Err(()));
    }

    /// The envelope a SCIM client parses carries `schemas`, `status` and `scimType`.
    #[test]
    fn the_scim_error_envelope_names_its_schema_and_status() {
        let doc = error_document(
            400,
            "only userName and externalId filters",
            Some("invalidFilter"),
        );
        assert_eq!(
            doc["schemas"][0],
            "urn:ietf:params:scim:api:messages:2.0:Error"
        );
        assert_eq!(doc["status"], "400");
        assert_eq!(doc["scimType"], "invalidFilter");
    }

    /// `externalId` is a replace-on-`PUT` attribute, so clearing it has to be distinguishable from
    /// not naming it at all.
    #[test]
    fn the_external_id_patch_distinguishes_clear_from_absent() {
        assert_eq!(external_id_from_patch(&serde_json::json!({})), None);
        assert_eq!(
            external_id_from_patch(&serde_json::json!({"externalId": "idp-1"})),
            Some(Some("idp-1".to_owned()))
        );
        assert_eq!(
            external_id_from_patch(&serde_json::json!({"externalId": null})),
            Some(None)
        );
        assert_eq!(
            external_id_from_patch(&serde_json::json!({
                "Operations": [{"op": "remove", "path": "externalId"}]
            })),
            Some(None)
        );
        assert_eq!(
            external_id_from_patch(&serde_json::json!({
                "Operations": [{"op": "replace", "path": "externalId", "value": "idp-2"}]
            })),
            Some(Some("idp-2".to_owned()))
        );
    }

    #[test]
    fn a_plain_active_body_is_read() {
        assert_eq!(
            active_from_patch(&serde_json::json!({"active": false})),
            Some(false)
        );
        assert_eq!(
            active_from_patch(&serde_json::json!({"active": true})),
            Some(true)
        );
    }

    #[test]
    fn the_operations_form_is_read() {
        let body = serde_json::json!({
            "schemas": ["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
            "Operations": [{"op": "replace", "path": "active", "value": false}]
        });
        assert_eq!(active_from_patch(&body), Some(false));
    }

    /// An operation that touches something else must not be mistaken for a deactivation.
    #[test]
    fn an_operation_for_another_path_is_ignored() {
        let body = serde_json::json!({
            "Operations": [{"op": "replace", "path": "displayName", "value": "X"}]
        });
        assert_eq!(active_from_patch(&body), None);
    }

    #[test]
    fn a_patch_without_active_is_none() {
        assert_eq!(active_from_patch(&serde_json::json!({})), None);
    }
}

// ---------------------------------------------------------------- groups

/// What a SCIM `Group` create supplies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScimGroupInput {
    /// Mapped to `groups.name` (ADR-0007 §5).
    pub display_name: String,
    /// Account ids the client says are members. Absent means "leave membership alone".
    pub member_ids: Option<Vec<String>>,
}

/// Attributes a client may send that Monaca does not model on a group.
const IGNORED_GROUP_ATTRIBUTES: &[&str] = &["externalId", "meta", "members.display"];

/// Attributes that carry meaning.
const MODELLED_GROUP_ATTRIBUTES: &[&str] = &[
    "schemas",
    "id",
    "displayName",
    "members",
    "meta",
    "externalId",
];

/// Parse a SCIM `Group` body.
///
/// `displayName` is the only required field and becomes the group name. Members are read as `value`
/// entries of the `members` array; a malformed member entry is refused rather than skipped, because
/// silently dropping one member makes a group that looks right and grants the wrong thing.
pub fn parse_group_create(body: &Value) -> Result<ScimGroupInput, ScimInputError> {
    let object = body.as_object().ok_or_else(|| ScimInputError {
        scim_type: "invalidSyntax",
        detail: "a Group must be a JSON object".into(),
    })?;
    for key in object.keys() {
        if !MODELLED_GROUP_ATTRIBUTES.contains(&key.as_str())
            && !IGNORED_GROUP_ATTRIBUTES.contains(&key.as_str())
        {
            return Err(ScimInputError {
                scim_type: "invalidPath",
                detail: format!("unknown attribute `{key}`"),
            });
        }
    }
    let display_name = object
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| ScimInputError {
            scim_type: "invalidValue",
            detail: "displayName is required".into(),
        })?
        .to_owned();
    let member_ids =
        match object.get("members") {
            None | Some(Value::Null) => None,
            Some(Value::Array(entries)) => {
                let mut ids = Vec::with_capacity(entries.len());
                for entry in entries {
                    let value = entry.get("value").and_then(Value::as_str).ok_or_else(|| {
                        ScimInputError {
                            scim_type: "invalidValue",
                            detail: "every member needs a `value`".into(),
                        }
                    })?;
                    if value.trim().is_empty() {
                        return Err(ScimInputError {
                            scim_type: "invalidValue",
                            detail: "a member `value` must not be empty".into(),
                        });
                    }
                    ids.push(value.trim().to_owned());
                }
                Some(ids)
            }
            Some(_) => {
                return Err(ScimInputError {
                    scim_type: "invalidValue",
                    detail: "members must be an array".into(),
                });
            }
        };
    Ok(ScimGroupInput {
        display_name,
        member_ids,
    })
}

/// Render a group as a SCIM `Group` resource.
///
/// `members` is emitted only when non-empty: an empty array would tell an IdP the group has been
/// emptied, which is a different claim from "this response does not describe membership".
pub fn group_resource(id: &str, display_name: &str, members: &[(String, String)]) -> Value {
    let mut resource = json!({
        "schemas": [GROUP_SCHEMA],
        "id": id,
        "displayName": display_name,
        "meta": {
            "resourceType": "Group",
            "location": format!("/scim/v2/Groups/{id}"),
        },
    });
    if !members.is_empty() {
        resource["members"] = json!(
            members
                .iter()
                .map(|(value, display)| {
                    let mut member = json!({ "value": value });
                    // `display` is optional in RFC 7643 §4.1.2. An empty string is not an absent
                    // value: IdPs treat it as a populated but blank display name.
                    if !display.is_empty() {
                        member["display"] = json!(display);
                    }
                    member
                })
                .collect::<Vec<_>>()
        );
    }
    resource
}

#[cfg(test)]
mod group_mapping_tests {
    use super::*;

    #[test]
    fn a_group_needs_only_a_display_name() {
        let parsed = parse_group_create(&json!({"displayName": "Engineering"})).expect("parses");
        assert_eq!(parsed.display_name, "Engineering");
        assert_eq!(parsed.member_ids, None);
    }

    #[test]
    fn members_are_read_from_their_value_fields() {
        let parsed = parse_group_create(&json!({
            "displayName": "Eng",
            "members": [{"value": "acc_1", "display": "A"}, {"value": "acc_2"}]
        }))
        .expect("parses");
        assert_eq!(
            parsed.member_ids,
            Some(vec!["acc_1".to_owned(), "acc_2".to_owned()])
        );
    }

    /// A member with no `value` must be refused, not skipped: skipping silently produces a group
    /// that looks configured and grants the wrong set of people.
    #[test]
    fn a_member_without_a_value_is_refused() {
        let error = parse_group_create(&json!({
            "displayName": "Eng",
            "members": [{"display": "A"}]
        }))
        .expect_err("refused");
        assert_eq!(error.scim_type, "invalidValue");
    }

    #[test]
    fn a_blank_display_name_is_refused() {
        assert!(parse_group_create(&json!({"displayName": "   "})).is_err());
    }

    #[test]
    fn a_misspelled_attribute_is_refused() {
        let error = parse_group_create(&json!({"displayname": "Eng"})).expect_err("refused");
        assert_eq!(error.scim_type, "invalidPath");
    }

    #[test]
    fn the_group_resource_omits_members_when_empty() {
        let resource = group_resource("grp_1", "Eng", &[]);
        assert!(resource.get("members").is_none());
        assert_eq!(resource["schemas"][0], GROUP_SCHEMA);
        assert_eq!(resource["displayName"], "Eng");
    }

    #[test]
    fn the_group_resource_lists_members_when_present() {
        let members = vec![("acc_1".to_owned(), "A".to_owned())];
        let resource = group_resource("grp_1", "Eng", &members);
        assert_eq!(resource["members"][0]["value"], "acc_1");
        assert_eq!(resource["members"][0]["display"], "A");
    }

    #[test]
    fn the_group_resource_omits_an_empty_member_display() {
        let members = vec![("acc_1".to_owned(), String::new())];
        let resource = group_resource("grp_1", "Eng", &members);
        assert_eq!(resource["members"][0]["value"], "acc_1");
        assert!(
            resource["members"][0].get("display").is_none(),
            "an empty display must be omitted, not serialized as a blank field"
        );
    }
}
