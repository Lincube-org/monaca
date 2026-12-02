//! Self-service agent grants — R6-03.
//!
//! Until now a grant could only be created by a tenant administrator through
//! `POST /v1/orgs/{org}/grants`, so every agent delegation needed a human with management
//! credentials. That is the wrong shape for the product: an agent owner who wants their agent to
//! reach a resource should approve it themselves, on the hosted page they already use for sessions,
//! passkeys and connected applications.
//!
//! These endpoints live on the **session cookie**, next to the rest of the account centre, and they
//! are self-service in the structural sense: there is no `account_id` parameter anywhere in this
//! module. The delegating account is whatever the cookie resolves to, so "approve a grant for
//! somebody else" is not a check that can be forgotten — it is an argument that does not exist.
//!
//! # The invariant that makes self-service safe
//!
//! **An account may only delegate scopes it holds itself.** Without that rule, self-service is a
//! privilege-escalation primitive: a read-only org member would approve `tools:admin` for their own
//! agent, mint a token through it, and reach everything the administrator was protecting. The
//! account's own scopes come from its org roles (`org_member_roles`), and a request outside that set
//! is refused with `403 MONACA_INSUFFICIENT_SCOPE` rather than silently narrowed — narrowing would
//! leave the caller believing an approval happened that did not.
//!
//! The rule is deliberately one-directional: the account may delegate *less* than it holds (a
//! grant is a subset), never more. That keeps delegated authority monotonically inside the
//! delegator's own authority, which is the property R6-01 will rely on for multi-hop exchange.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
use monaca_oidc::{is_absolute_http_url, valid_scope};
use monaca_store::{GrantRow, OrgRow, TenantRow};
use monaca_types::{AccountId, AgentId, EventId, GrantId, TypedId};
use serde::Deserialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::account::signed_in_account;
use crate::error::{ApiError, kinds};
use crate::state::AppState;

/// The body of `POST /t/{tenant}/account/agent-grants`.
#[derive(Debug, Deserialize)]
pub struct ApproveGrantBody {
    /// The agent that will act for the signed-in account.
    pub agent_id: String,
    /// The scopes being delegated. Must be a subset of the account's own org scopes.
    pub scopes: Vec<String>,
    /// The single `aud` this grant authorizes.
    pub resource: String,
    /// Optional RFC 3339 expiry; absent means the grant does not expire on its own.
    pub expires_at: Option<String>,
}

/// The `agent` filter of the list endpoint.
#[derive(Debug, Deserialize)]
pub struct GrantListQuery {
    /// Only grants for this agent.
    pub agent: Option<String>,
    /// Only grants that could still mint a token (not revoked, not expired).
    pub active: Option<bool>,
}

/// `GET /t/{tenant}/account/agent-grants` — what this account has delegated.
///
/// Revoked and expired grants are included by default, because the page doubles as the account's
/// record of what it once approved; `?active=true` narrows to what is currently usable.
pub async fn list_account_agent_grants(
    State(state): State<Arc<AppState>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Query(query): Query<GrantListQuery>,
) -> Result<Json<Value>, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant, &headers).await?;
    let account_id = account.account_id();
    let agent_filter = match query.agent.as_deref() {
        Some(raw) => Some(
            AgentId::parse(raw)
                .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an agent id"))?,
        ),
        None => None,
    };
    let active_only = query.active.unwrap_or(false);

    // The grants table is org-scoped, so the listing walks every org the account belongs to. That is
    // a small, bounded set (an account's orgs), and it is the only way to answer "what have I
    // approved" without the caller naming an org — which would make the answer depend on a guess.
    let mut items: Vec<Value> = Vec::new();
    for org in state.store.orgs(&tenant).await? {
        let ctx = org.ctx(&tenant);
        let mut tx = state.store.begin_org(&ctx).await?;
        if state
            .store
            .org_member_role(&mut *tx, account_id)
            .await?
            .is_none()
        {
            tx.rollback().await?;
            continue;
        }
        let rows = state
            .store
            .account_grants(&mut *tx, account_id, active_only)
            .await?;
        tx.rollback().await?;
        for row in rows {
            let agent_id = AgentId::from_uuid(row.agent_id);
            if let Some(filter) = agent_filter
                && filter != agent_id
            {
                continue;
            }
            items.push(grant_json(&org, &row));
        }
    }

    Ok(Json(json!({ "items": items, "next": null })))
}

/// `POST /t/{tenant}/account/agent-grants` — approve a grant for the signed-in account.
///
/// The account is the delegator, taken from the session; there is deliberately no way to name a
/// different one.
pub async fn approve_agent_grant(
    State(state): State<Arc<AppState>>,
    Path(tenant): Path<String>,
    headers: HeaderMap,
    Json(body): Json<ApproveGrantBody>,
) -> Result<Response, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant, &headers).await?;
    let account_id = account.account_id();

    let agent_id = AgentId::parse(&body.agent_id)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not an agent id"))?;
    if body.scopes.is_empty() || !body.scopes.iter().all(|scope| valid_scope(scope)) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "scopes must be non-empty and match the scope grammar",
        ));
    }
    if !is_absolute_http_url(&body.resource) {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "resource must be an absolute http(s) URL",
        ));
    }
    let expires_at = match body.expires_at.as_deref() {
        Some(raw) => {
            let parsed = OffsetDateTime::parse(raw, &Rfc3339).map_err(|_| {
                ApiError::problem(kinds::INVALID_REQUEST, "expires_at is not RFC 3339")
            })?;
            if parsed <= state.now() {
                return Err(ApiError::problem(
                    kinds::INVALID_REQUEST,
                    "expires_at is in the past",
                ));
            }
            Some(parsed)
        }
        None => None,
    };

    let org = state
        .store
        .org_of_agent(&tenant, agent_id)
        .await?
        .ok_or_else(|| ApiError::not_found("agent"))?;
    let ctx = org.ctx(&tenant);

    let mut tx = state.store.begin_org(&ctx).await?;

    // Membership is checked before anything is written, so a non-member cannot create a grant even
    // if every other check would pass. `members.role` is the authoritative membership record; the
    // finer-grained `member_roles` rows are additive.
    let membership = state.store.org_member_role(&mut *tx, account_id).await?;
    let Some(membership) = membership else {
        tx.rollback().await?;
        return Err(ApiError::not_found("agent"));
    };
    let roles = state.store.org_member_roles(&mut *tx, account_id).await?;

    // What this account may delegate.
    //
    // Two mechanisms coexist here and only reading one of them is wrong: `members.role` is the
    // original single role (`owner`/`admin`/`member`), and `roles`+`member_roles` is the later
    // fine-grained scope carrier. This check originally read only the latter — which made an org
    // *owner* look like they held no scopes at all on a fresh tenant, so self-service refused the
    // one account that obviously should be allowed. Found by verifying against a real database
    // rather than by reading the code.
    //
    // The rule:
    //   * `owner` / `admin` hold every scope the org defines. If the org defines no roles yet, they
    //     are not restricted to the empty set — they are the org's authority, and a rule that
    //     reduced them to nothing would make the feature unusable on a default tenant while
    //     granting them nothing they could not already take by editing the org. That is not a
    //     privilege escalation; an owner can already delete the org.
    //   * `member` holds exactly the union of its `member_roles` scopes.
    //
    // In every case a grant may only be a *subset* of what the account holds, never more.
    let org_defined: BTreeSet<&str> = {
        let mut set = BTreeSet::new();
        for role in state.store.org_roles(&mut *tx).await? {
            for scope in &role.scopes {
                set.insert(scope.as_str());
            }
        }
        set
    };
    let is_privileged = matches!(membership.as_str(), "owner" | "admin");
    let held: BTreeSet<&str> = if is_privileged && org_defined.is_empty() {
        // No org roles defined: the owner/admin is the only authority, so the check reduces to the
        // scope grammar already applied above.
        body.scopes.iter().map(String::as_str).collect()
    } else if is_privileged {
        org_defined
    } else {
        roles
            .iter()
            .flat_map(|role| role.scopes.iter().map(String::as_str))
            .collect()
    };
    let excessive: Vec<&str> = body
        .scopes
        .iter()
        .map(String::as_str)
        .filter(|scope| !held.contains(scope))
        .collect();
    if !excessive.is_empty() {
        tx.rollback().await?;
        return Err(ApiError::problem(
            kinds::INSUFFICIENT_SCOPE,
            format!(
                "this account does not hold: {}; a grant may only delegate scopes the account has",
                excessive.join(", ")
            ),
        ));
    }

    // The agent must be usable; a disabled agent cannot mint a token, so approving a grant for one
    // would create authority that silently cannot be exercised.
    let Some(agent) = state.store.agent(&mut *tx, agent_id).await? else {
        tx.rollback().await?;
        return Err(ApiError::not_found("agent"));
    };
    if agent.state != "active" {
        tx.rollback().await?;
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "the agent is disabled and cannot use a grant",
        ));
    }

    // A de-duplicated, sorted list makes the stored value stable and the audit payload comparable
    // across approvals; the set is what the token mint checks anyway.
    let scopes: Vec<String> = {
        let mut unique: BTreeSet<String> = BTreeSet::new();
        for scope in &body.scopes {
            unique.insert(scope.clone());
        }
        unique.into_iter().collect()
    };

    let grant = state
        .store
        .create_grant(
            &mut *tx,
            GrantId::new(),
            agent_id,
            account_id,
            &scopes,
            &body.resource,
            &json!({}),
            expires_at,
            // `created_by` is the account, not an administrator: that column is how an operator
            // tells a self-service approval from one issued on someone's behalf.
            account_id.uuid(),
        )
        .await?;

    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        // A distinct action from `grant.created`, which is the administrator path. Keeping them
        // separate is what lets an operator answer "did this account approve this, or was it issued
        // to them" from the chain alone.
        action: "grant.approved".into(),
        actor_chain: vec![AuditActor::account(account_id)],
        subject: AuditSubject {
            subject_type: AuditActorType::Grant,
            id: Some(grant.grant_id().to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: Some(grant.grant_id()),
        jti: None,
        payload: json!({
            "agent_id": agent_id.to_typed_string(),
            "scopes": grant.scopes,
            "resource": grant.resource,
            "expires_at": grant.expires_at.map(crate::management::ts),
            "org": org.slug,
        }),
    };
    state
        .store
        .audit_append(&mut *tx, &ctx.schema_name, &event)
        .await?;
    tx.commit().await?;

    Ok((StatusCode::CREATED, Json(grant_json(&org, &grant))).into_response())
}

/// `DELETE /t/{tenant}/account/agent-grants/{grant}` — withdraw an approval.
///
/// Only the delegating account can withdraw its own grant: the lookup is by `(grant, account)` and
/// a mismatch is the same `404` as a grant that does not exist, so the endpoint does not become a
/// way to enumerate other accounts' grants.
pub async fn withdraw_agent_grant(
    State(state): State<Arc<AppState>>,
    Path((tenant, grant)): Path<(String, String)>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (tenant, account) = signed_in_account(&state, &tenant, &headers).await?;
    let account_id = account.account_id();
    let grant_id = GrantId::parse(&grant)
        .map_err(|_| ApiError::problem(kinds::INVALID_REQUEST, "not a grant id"))?;

    let Some((org, row)) = find_own_grant(&state, &tenant, account_id, grant_id).await? else {
        return Err(ApiError::not_found("grant"));
    };
    if row.revoked_at.is_some() {
        return Err(ApiError::problem(
            kinds::GRANT_REVOKED,
            "grant was already withdrawn",
        ));
    }

    let ctx = org.ctx(&tenant);
    let mut tx = state.store.begin_org(&ctx).await?;
    let revoked = state.store.revoke_grant(&mut *tx, grant_id).await?;
    if !revoked {
        tx.rollback().await?;
        return Err(ApiError::problem(
            kinds::GRANT_REVOKED,
            "grant was already withdrawn",
        ));
    }
    let event = AuditEvent {
        id: EventId::new(),
        at: state.now(),
        action: "grant.revoked".into(),
        actor_chain: vec![AuditActor::account(account_id)],
        subject: AuditSubject {
            subject_type: AuditActorType::Grant,
            id: Some(grant_id.to_typed_string()),
        },
        decision: AuditDecision::Allow,
        grant_id: Some(grant_id),
        jti: None,
        payload: json!({
            "agent_id": AgentId::from_uuid(row.agent_id).to_typed_string(),
            "by": "account",
            "org": org.slug,
        }),
    };
    state
        .store
        .audit_append(&mut *tx, &ctx.schema_name, &event)
        .await?;
    tx.commit().await?;

    Ok(StatusCode::NO_CONTENT)
}

/// The account's own grant with this id, plus the org it lives in.
///
/// Walks only the orgs the account belongs to, and returns `None` for a grant that belongs to
/// somebody else — which is what keeps the `404` indistinguishable from "no such grant".
async fn find_own_grant(
    state: &Arc<AppState>,
    tenant: &TenantRow,
    account_id: AccountId,
    grant_id: GrantId,
) -> Result<Option<(OrgRow, GrantRow)>, ApiError> {
    for org in state.store.orgs(tenant).await? {
        let ctx = org.ctx(tenant);
        let mut tx = state.store.begin_org(&ctx).await?;
        let row = state.store.grant(&mut *tx, grant_id).await?;
        tx.rollback().await?;
        match row {
            Some(row) if row.account_id == account_id.uuid() => return Ok(Some((org, row))),
            _ => continue,
        }
    }
    Ok(None)
}

/// One grant as the account page renders it.
fn grant_json(org: &OrgRow, grant: &GrantRow) -> Value {
    json!({
        "id": grant.grant_id().to_typed_string(),
        "org": org.slug,
        "agent_id": AgentId::from_uuid(grant.agent_id).to_typed_string(),
        "scopes": grant.scopes,
        "resource": grant.resource,
        "expires_at": grant.expires_at.map(crate::management::ts),
        "revoked_at": grant.revoked_at.map(crate::management::ts),
        "created_at": crate::management::ts(grant.created_at),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roles(scopes: &[&[&str]]) -> Vec<monaca_store::OrgRoleRow> {
        scopes
            .iter()
            .enumerate()
            .map(|(index, scopes)| monaca_store::OrgRoleRow {
                id: uuid::Uuid::now_v7(),
                name: format!("role-{index}"),
                description: String::new(),
                scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
                created_at: OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("ts"),
            })
            .collect()
    }

    /// The rule that keeps self-service from being an escalation primitive, for both membership
    /// mechanisms.
    ///
    /// Mirrors the handler: `owner`/`admin` hold what the org defines (or anything, when the org
    /// defines nothing); `member` holds the union of its fine-grained roles.
    fn refused(
        membership: &str,
        roles: &[monaca_store::OrgRoleRow],
        org_defined: &[&str],
        requested: &[&str],
    ) -> Vec<String> {
        let defined: BTreeSet<&str> = org_defined.iter().copied().collect();
        let is_privileged = matches!(membership, "owner" | "admin");
        let held: BTreeSet<&str> = if is_privileged && defined.is_empty() {
            requested.iter().copied().collect()
        } else if is_privileged {
            defined
        } else {
            roles
                .iter()
                .flat_map(|role| role.scopes.iter().map(String::as_str))
                .collect()
        };
        requested
            .iter()
            .filter(|scope| !held.contains(**scope))
            .map(|scope| (*scope).to_owned())
            .collect()
    }

    #[test]
    fn a_member_may_hold_only_what_its_roles_grant() {
        let held = roles(&[&["tools:read", "tools:write"]]);
        assert!(refused("member", &held, &["tools:read", "tools:write"], &["tools:read"]).is_empty());
        // Escalation is refused, and the refusal names every offending scope so the page can say
        // which one the account lacks.
        assert_eq!(
            refused("member", &held, &[], &["tools:admin"]),
            vec!["tools:admin"]
        );
        assert_eq!(
            refused("member", &held, &[], &["tools:read", "billing:admin"]),
            vec!["billing:admin"]
        );
    }

    #[test]
    fn scopes_accumulate_across_every_role_a_member_holds() {
        // Two narrow roles together can authorize something neither grants alone; a check that read
        // only the first role would wrongly refuse it.
        let held = roles(&[&["tools:read"], &["tools:write"]]);
        assert!(refused("member", &held, &[], &["tools:read", "tools:write"]).is_empty());
    }

    #[test]
    fn a_member_with_no_roles_holds_nothing() {
        assert_eq!(
            refused("member", &[], &[], &["tools:read"]),
            vec!["tools:read"]
        );
    }

    #[test]
    fn an_owner_holds_whatever_the_org_defines() {
        // The bug this test exists for: reading only `member_roles` made an org owner look like they
        // held nothing, so self-service refused the one account that obviously should be allowed.
        assert!(refused("owner", &[], &["tools:read", "tools:write"], &["tools:read"]).is_empty());
        assert_eq!(
            refused("owner", &[], &["tools:read"], &["tools:admin"]),
            vec!["tools:admin"]
        );
        assert!(refused("admin", &[], &["tools:read"], &["tools:read"]).is_empty());
    }

    #[test]
    fn an_owner_of_an_org_with_no_roles_is_not_reduced_to_the_empty_set() {
        // A fresh org defines no roles. Restricting the owner to the empty set would make the
        // feature unusable on a default tenant while granting nothing they could not already take
        // by editing the org -- an owner can delete it.
        assert!(refused("owner", &[], &[], &["tools:read"]).is_empty());
        // A `member` in that same org is still held to its (empty) roles.
        assert_eq!(
            refused("member", &[], &[], &["tools:read"]),
            vec!["tools:read"]
        );
    }

    #[test]
    fn delegated_scopes_are_stored_deduplicated_and_sorted() {
        let requested = ["tools:write", "tools:read", "tools:write"];
        let unique: BTreeSet<String> = requested.iter().map(|s| (*s).to_owned()).collect();
        let stored: Vec<String> = unique.into_iter().collect();
        assert_eq!(
            stored,
            vec!["tools:read".to_owned(), "tools:write".to_owned()]
        );
    }
}
