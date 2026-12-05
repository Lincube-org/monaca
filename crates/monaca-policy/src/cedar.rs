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

use cedar_policy::{Authorizer, Context, Decision as CedarDecision, Entities, EntityUid, PolicySet, Request};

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
        /// `no_policy`, `malformed`, `no_match`, or `error`.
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
    if policy_set.is_empty() {
        return InstanceDecision::Deny { layer: "no_policy" };
    }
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
    match Authorizer::new().is_authorized(&request, &policy_set, &entities) {
        CedarDecision::Allow => InstanceDecision::Allow,
        CedarDecision::Deny => InstanceDecision::Deny { layer: "no_match" },
    }
}
