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
pub fn evaluate_instance(
    policies: &str,
    request: &InstanceRequest,
    entities: &str,
) -> InstanceDecision {
    let Ok(policy_set) = policies.parse::<PolicySet>() else {
        return InstanceDecision::Deny { layer: "malformed" };
    };
    let Ok(entities) = Entities::from_json_str(entities, None) else {
        return InstanceDecision::Deny { layer: "error" };
    };
    let (Ok(principal), Ok(action), Ok(resource)) = (
        request.principal.parse::<EntityUid>(),
        request.action.parse::<EntityUid>(),
        request.resource.parse::<EntityUid>(),
    ) else {
        return InstanceDecision::Deny { layer: "error" };
    };
    let Ok(request) = Request::new(principal, action, resource, Context::empty(), None) else {
        return InstanceDecision::Deny { layer: "error" };
    };
    // `is_authorized` returns a `Response`, not a `Decision` — the decision is one field of it.
    // An empty policy set reaches here too: Cedar denies when no policy permits, which is the
    // fail-closed answer, so it does not need its own branch.
    let response = Authorizer::new().is_authorized(&request, &policy_set, &entities);
    match response.decision() {
        CedarDecision::Allow => InstanceDecision::Allow,
        CedarDecision::Deny => InstanceDecision::Deny { layer: "no_match" },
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
