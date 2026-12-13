//! Instance-level decisions — R5-02, ADR 0015.
//!
//! The layer order is the whole design: **scope narrows first, then the resource indicator, then
//! this**. Nothing here can grant what an earlier layer refused, because an earlier refusal never
//! reaches this function.
//!
//! Fail-closed, three ways, all explicit:
//!
//! * no policy applies — [`evaluate_instance`] returns `Deny`, because a missing policy is not a
//!   permission;
//! * the policy set does not parse — `Deny`, and the parse error is not echoed (it can quote the
//!   policy text back to a caller who should not see it);
//! * the request cannot be built from the attributes given — `Deny`, because a policy written
//!   against `owner` must not be satisfied by a request that omits it.

use cedar_policy::{
    Authorizer, Context, Decision as CedarDecision, Entities, EntityUid, PolicySet, Request,
};

use crate::{EntityRef, PolicyDecision, PolicyError, PolicyRequest};

fn entity_uid(entity: &EntityRef) -> Result<EntityUid, PolicyError> {
    let id = serde_json::to_string(&entity.id).map_err(|_| PolicyError::MalformedRequest)?;
    format!("{}::{}", entity.entity_type, id)
        .parse::<EntityUid>()
        .map_err(|_| PolicyError::MalformedRequest)
}

/// Validate a policy set before it is installed in an authorizer.
pub fn validate_policy(policies: &str) -> Result<(), PolicyError> {
    policies
        .parse::<PolicySet>()
        .map(|_| ())
        .map_err(|_| PolicyError::MalformedPolicy)
}

/// Evaluate the canonical request. Policy parsing and request conversion are typed failures;
/// an otherwise valid request with no matching permit is a normal default-deny result.
pub fn evaluate(policies: &str, request: &PolicyRequest) -> Result<PolicyDecision, PolicyError> {
    evaluate_with_entities(policies, request, "[]")
}

/// Evaluate using a caller-provided Cedar entity store while retaining the canonical request shape.
pub fn evaluate_with_entities(
    policies: &str,
    request: &PolicyRequest,
    entities_json: &str,
) -> Result<PolicyDecision, PolicyError> {
    validate_policy(policies)?;
    let policy_set = policies
        .parse::<PolicySet>()
        .map_err(|_| PolicyError::MalformedPolicy)?;
    let principal = entity_uid(&request.principal)?;
    let action = entity_uid(&request.action)?;
    let resource = entity_uid(&request.resource)?;
    let context = Context::from_json_str(&request.context.to_string(), None)
        .map_err(|_| PolicyError::MalformedRequest)?;
    let cedar_request = Request::new(principal, action, resource, context, None)
        .map_err(|_| PolicyError::MalformedRequest)?;
    let entities =
        Entities::from_json_str(entities_json, None).map_err(|_| PolicyError::Evaluation)?;
    let response = Authorizer::new().is_authorized(&cedar_request, &policy_set, &entities);
    Ok(match response.decision() {
        CedarDecision::Allow => PolicyDecision::Allow,
        CedarDecision::Deny => PolicyDecision::Deny,
    })
}

/// One instance-level question.
#[derive(Debug, Clone)]
pub struct InstanceRequest {
    /// The principal's entity uid, derived from the bearer token — never from a request body.
    pub principal: String,
    /// The action, e.g. `Action::"delete"`.
    pub action: String,
    /// The resource instance, e.g. `Note::"note_01…"`.
    pub resource: String,
}

/// The outcome, with the layer that decided it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceDecision {
    /// The policy set permits the action.
    Allow,
    /// Denied. `layer` is what an operator needs: which knob to turn, not which expression matched.
    Deny {
        /// `malformed`, `no_match`, or `error`.
        layer: &'static str,
    },
}

/// Evaluate one instance-level question against a Cedar policy set.
///
/// Any input that cannot be turned into a well-formed request is a **deny**, not an error: this
/// function is on an authorization path, and an authorization path that can panic or propagate is
/// an outage or a bypass.
fn canonical_entity(raw: &str) -> Result<EntityRef, PolicyError> {
    let (entity_type, encoded_id) = raw.split_once("::").ok_or(PolicyError::MalformedRequest)?;
    let id =
        serde_json::from_str::<String>(encoded_id).map_err(|_| PolicyError::MalformedRequest)?;
    Ok(EntityRef {
        entity_type: entity_type.to_owned(),
        id,
    })
}

pub fn evaluate_instance(
    policies: &str,
    request: &InstanceRequest,
    entities: &str,
) -> InstanceDecision {
    // Preserve the instance endpoint's historical entity input while ensuring it uses the same
    // canonical request/evaluator as tool policy. Entity relationships remain an instance-only
    // extension until the canonical entity store is carried by PolicyRequest.
    if Entities::from_json_str(entities, None).is_err() {
        return InstanceDecision::Deny { layer: "error" };
    }
    let canonical = PolicyRequest {
        principal: match canonical_entity(&request.principal) {
            Ok(value) => value,
            Err(_) => return InstanceDecision::Deny { layer: "error" },
        },
        action: match canonical_entity(&request.action) {
            Ok(value) => value,
            Err(_) => return InstanceDecision::Deny { layer: "error" },
        },
        resource: match canonical_entity(&request.resource) {
            Ok(value) => value,
            Err(_) => return InstanceDecision::Deny { layer: "error" },
        },
        context: serde_json::Value::Object(serde_json::Map::new()),
    };
    match evaluate_with_entities(policies, &canonical, entities) {
        Ok(PolicyDecision::Allow) => InstanceDecision::Allow,
        Ok(PolicyDecision::Deny) => InstanceDecision::Deny { layer: "no_match" },
        Err(PolicyError::MalformedPolicy) => InstanceDecision::Deny { layer: "malformed" },
        Err(_) => InstanceDecision::Deny { layer: "error" },
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> InstanceRequest {
        InstanceRequest {
            principal: r#"User::"alice""#.to_owned(),
            action: r#"Action::"delete""#.to_owned(),
            resource: r#"Note::"note_01""#.to_owned(),
        }
    }

    const ALLOW_ALL: &str = r#"permit(principal, action, resource);"#;
    const EMPTY: &str = "";

    fn canonical_request() -> PolicyRequest {
        PolicyRequest {
            principal: EntityRef {
                entity_type: "User".into(),
                id: "alice".into(),
            },
            action: EntityRef {
                entity_type: "Action".into(),
                id: "delete".into(),
            },
            resource: EntityRef {
                entity_type: "Note".into(),
                id: "note_01".into(),
            },
            context: serde_json::json!({}),
        }
    }

    #[test]
    fn canonical_model_defaults_to_deny_and_matches_instance_model() {
        assert_eq!(
            evaluate(EMPTY, &canonical_request()),
            Ok(PolicyDecision::Deny)
        );
        assert_eq!(
            evaluate(ALLOW_ALL, &canonical_request()),
            Ok(PolicyDecision::Allow)
        );
        assert_eq!(
            evaluate_instance(ALLOW_ALL, &request(), "[]"),
            InstanceDecision::Allow
        );
    }

    #[test]
    fn malformed_policy_and_request_are_typed_failures() {
        assert_eq!(
            validate_policy("permit(principal"),
            Err(PolicyError::MalformedPolicy)
        );
        let malformed = PolicyRequest {
            principal: EntityRef {
                entity_type: "".into(),
                id: "alice".into(),
            },
            ..canonical_request()
        };
        assert_eq!(
            evaluate(ALLOW_ALL, &malformed),
            Err(PolicyError::MalformedRequest)
        );
    }

    #[test]
    fn a_matching_policy_allows() {
        let decision = evaluate_instance(ALLOW_ALL, &request(), "[]");
        assert_eq!(decision, InstanceDecision::Allow);
    }

    #[test]
    fn an_empty_policy_set_denies() {
        // Fail-closed: a missing policy is not a permission.
        assert_eq!(
            evaluate_instance(EMPTY, &request(), "[]"),
            InstanceDecision::Deny { layer: "no_match" }
        );
    }

    #[test]
    fn a_malformed_policy_denies() {
        let decision = evaluate_instance("permit(principal, action", &request(), "[]");
        assert_eq!(decision, InstanceDecision::Deny { layer: "malformed" });
    }

    #[test]
    fn a_request_that_cannot_be_built_denies() {
        let broken = InstanceRequest {
            principal: "alice".to_owned(),
            ..request()
        };
        assert_eq!(
            evaluate_instance(ALLOW_ALL, &broken, "[]"),
            InstanceDecision::Deny { layer: "error" }
        );
    }
}
