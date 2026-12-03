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

use serde_json::{Value, json};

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
