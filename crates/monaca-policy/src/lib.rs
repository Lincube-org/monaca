//! Scope decisions.
//!
//! M0 answers exactly one question — does a granted scope set satisfy a required one — and
//! answers it with [`scope_satisfies`], which is a pure function both the Rust server and the
//! napi layer call. Keeping it here (rather than in `monaca-core`) means the answer is identical
//! on both sides of the FFI boundary: `monaca-core` re-exports it, and `crates/monaca-napi`
//! binds that re-export.
//!
//! M1 adds Cedar: a versioned per-organization policy set evaluated by `cedar-policy`, reached
//! through the `cedar` feature. The M0 surface stays as-is; Cedar only decides the cases M0
//! would have denied.

mod scope;

pub use scope::{InvalidScope, is_valid_scope, scope_satisfies};

/// One typed Cedar entity reference in an authorization request.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EntityRef {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
}

/// The canonical request shared by Rust policy evaluation and the native/TypeScript adapter.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct PolicyRequest {
    pub principal: EntityRef,
    pub action: EntityRef,
    pub resource: EntityRef,
    #[serde(default)]
    pub context: serde_json::Value,
}

/// Canonical policy result. A missing match is always [`PolicyDecision::Deny`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyDecision {
    Allow,
    Deny,
}

/// Typed failures; callers must not turn these into an allow or silently swallow them.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("policy text is malformed")]
    MalformedPolicy,
    #[error("authorization request is malformed")]
    MalformedRequest,
    #[error("policy evaluation failed")]
    Evaluation,
}

/// The M0 policy decision, kept as its own type so a caller cannot confuse "the scope check
/// said no" with "policy evaluation failed".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// The requested action is permitted.
    Allow,
    /// The requested action is denied by policy.
    Deny,
}

impl Decision {
    /// Whether this decision permits the action.
    pub const fn is_allow(self) -> bool {
        matches!(self, Decision::Allow)
    }
}

#[cfg(feature = "cedar")]
mod cedar;
#[cfg(feature = "cedar")]
pub use cedar::{
    InstanceDecision, InstanceRequest, evaluate, evaluate_instance, evaluate_with_entities,
    validate_policy,
};
