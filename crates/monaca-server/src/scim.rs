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

use axum::extract::{Path, State};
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
        assert_eq!(doc["schemas"][0], "urn:ietf:params:scim:api:messages:2.0:Error");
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
    responses((status = 200, description = "The capabilities this SCIM service supports."))
)]
pub async fn get_service_provider_config(State(state): State<Arc<AppState>>, Path(slug): Path<String>) -> Result<axum::Json<Value>, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(axum::Json(service_provider_config()))
}

/// `GET /t/{tenant}/scim/v2/ResourceTypes`.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/ResourceTypes",
    tag = "scim",
    summary = "SCIM resource types",
    responses((status = 200, description = "The resource types this service exposes."))
)]
pub async fn get_resource_types(State(state): State<Arc<AppState>>, Path(slug): Path<String>) -> Result<axum::Json<Value>, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(axum::Json(resource_types()))
}

/// `GET /t/{tenant}/scim/v2/Schemas`.
#[utoipa::path(
    get,
    path = "/t/{tenant}/scim/v2/Schemas",
    tag = "scim",
    summary = "SCIM schemas",
    responses((status = 200, description = "The schemas this service implements."))
)]
pub async fn get_schemas(State(state): State<Arc<AppState>>, Path(slug): Path<String>) -> Result<axum::Json<Value>, ApiError> {
    require_tenant(&state, &slug).await?;
    Ok(axum::Json(schemas()))
}
