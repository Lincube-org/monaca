//! OpenID Connect Back-Channel Logout 1.0 — R1-04.
//!
//! When a session ends, the relying party is told out of band: a signed logout token is POSTed to
//! the URI it registered, so the RP can drop its own cookie without the browser being involved.
//! Front-channel logout cannot do this — it needs the user's browser to visit every RP, and this
//! provider deliberately does not advertise `frontchannel_logout_supported` (R1-03).
//!
//! Three rules shape the implementation:
//!
//! * **The logout must not depend on the RP.** Delivery is spawned and bounded by a timeout: a
//!   dead relying party cannot delay, fail, or roll back the local logout, which has already
//!   happened by the time the token is minted.
//! * **The token is addressed to one audience.** `aud` is the client's `client_id` and nothing
//!   else, so a token minted for application A cannot be replayed at application B — B's RP checks
//!   `aud` and refuses it. That is the negative case this feature has to make possible.
//! * **One token per session end.** The caller only reaches this code when
//!   `revoke_session` reported that it actually revoked something, so a repeated logout of an
//!   already-ended session sends nothing and cannot be used as a delivery amplifier.

use std::sync::Arc;
use std::time::Duration;

use monaca_types::{AccountId, SessionId, TypedId};
use serde_json::json;
use uuid::Uuid;

use crate::state::AppState;

/// The specification's fixed event member (§2.4 of the back-channel logout specification).
pub const EVENTS_CLAIM: &str = "http://schemas.openid.net/event/backchannel-logout";

/// How long a delivery may take before it is abandoned.
const DELIVERY_TIMEOUT: Duration = Duration::from_secs(5);

/// How long a logout token may live. A logout is acted on immediately or not at all, so a longer
/// life would only widen the replay window of a captured one.
pub const LOGOUT_TOKEN_TTL_SECS: i64 = 120;

/// The logout token's claims, as a pure function.
///
/// Split out from signing so the *shape* is pinned by a unit test rather than only by an
/// end-to-end script: `aud` addresses exactly one application (so a token minted for A is refused
/// at B), `events` is what tells an RP this is not an id_token, and the lifetime is fixed. A
/// builder that drifted on any of those would still sign and still be delivered.
pub fn logout_claims(
    issuer: &str,
    client_id: &str,
    issued_at: i64,
    jti: &str,
    account: Uuid,
    session: Uuid,
) -> serde_json::Value {
    json!({
        "iss": issuer,
        "aud": client_id,
        "iat": issued_at,
        "exp": issued_at + LOGOUT_TOKEN_TTL_SECS,
        "jti": jti,
        "sub": AccountId::from_uuid(account).to_typed_string(),
        "sid": SessionId::from_uuid(session).to_typed_string(),
        "events": { EVENTS_CLAIM: {} },
    })
}

/// Mint a logout token for one application and one session.
pub async fn logout_token(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    client_id: &str,
    account: Uuid,
    session: Uuid,
) -> Result<String, String> {
    let key = state
        .signing_key(tenant)
        .await
        .map_err(|err| err.to_string())?;
    let now = state.now().unix_timestamp();
    let claims = logout_claims(
        &tenant.issuer,
        client_id,
        now,
        &Uuid::now_v7().to_string(),
        account,
        session,
    );
    key.sign("JWT", &claims).map_err(|err| err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> serde_json::Value {
        logout_claims(
            "https://id.example/t/acme",
            "my-app",
            1_700_000_000,
            "01a240ef-a38f-76f8-9cc9-fb199a3dc8ed",
            Uuid::now_v7(),
            Uuid::now_v7(),
        )
    }

    #[test]
    fn the_token_addresses_exactly_one_audience() {
        // A logout token minted for one application must be refusable at every other one; that is
        // the whole reason the negative case in this feature's acceptance can exist.
        assert_eq!(claims()["aud"], serde_json::json!("my-app"));
    }

    #[test]
    fn the_events_member_is_what_makes_it_a_logout_token() {
        let value = claims();
        assert!(value["events"].get(EVENTS_CLAIM).is_some(), "events marker");
        assert!(value["events"][EVENTS_CLAIM].is_object());
    }

    #[test]
    fn it_carries_both_identifiers_and_a_bounded_lifetime() {
        let value = claims();
        assert!(value["sub"].as_str().expect("sub").starts_with("acc_"));
        assert!(value["sid"].as_str().expect("sid").starts_with("ses_"));
        assert!(value["jti"].is_string());
        assert_eq!(
            value["exp"].as_i64().expect("exp") - value["iat"].as_i64().expect("iat"),
            LOGOUT_TOKEN_TTL_SECS
        );
    }

    #[test]
    fn it_can_never_be_mistaken_for_an_id_token() {
        // An RP must refuse to treat a logout token as an authentication assertion. The claims an
        // id_token carries for that purpose are absent by construction.
        let value = claims();
        for forbidden in ["nonce", "at_hash", "email", "auth_time", "amr", "acr"] {
            assert!(
                value.get(forbidden).is_none(),
                "a logout token must not carry {forbidden}"
            );
        }
    }
}

/// Tell one application that a session ended.
///
/// Returns only after the delivery attempt settles, so the caller can log the outcome, but the
/// caller is expected to spawn it: nothing here may run on the logout's critical path.
pub async fn deliver_logout_token(
    state: Arc<AppState>,
    tenant: monaca_store::TenantRow,
    client: monaca_store::ClientRow,
    account: Uuid,
    session: Uuid,
) {
    let Some(uri) = state
        .store
        .client_backchannel_logout(&tenant, client.id)
        .await
        .ok()
        .flatten()
    else {
        return;
    };
    let token = match logout_token(&state, &tenant, &client.client_id, account, session).await {
        Ok(token) => token,
        Err(err) => {
            tracing::warn!(%err, client = client.client_id.as_str(), "could not mint a logout token");
            return;
        }
    };
    // The relying party's URI is tenant configuration, so it gets the same outbound screen as a
    // webhook: resolve once, refuse non-public addresses in production, pin the checked addresses
    // and follow no redirects.
    let allow_private = state.config.allow_private_outbound || !state.config.production;
    let guarded = match crate::outbound::guard(
        &uri,
        443,
        allow_private,
        state.config.production,
    )
    .await
    {
        Ok(guarded) => guarded,
        Err(refusal) => {
            tracing::warn!(
                client = client.client_id.as_str(),
                reason = refusal.detail(),
                "back-channel logout endpoint refused"
            );
            return;
        }
    };
    let http = match crate::outbound::client(&guarded, DELIVERY_TIMEOUT) {
        Ok(client) => client,
        Err(err) => {
            tracing::warn!(client = client.client_id.as_str(), %err, "back-channel logout client failed");
            return;
        }
    };
    // §2.5: the token travels in the form body, never the query string — a query string ends up in
    // proxy logs and Referer headers, and a logout token is a bearer of the fact that a session
    // ended for that subject.
    let response = tokio::time::timeout(
        DELIVERY_TIMEOUT,
        http.post(&uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("user-agent", "monaca-backchannel-logout/0.1")
            .form(&[("logout_token", token.as_str())])
            .send(),
    )
    .await;
    match response {
        Ok(Ok(response)) if response.status().is_success() => {
            tracing::info!(
                client = client.client_id.as_str(),
                "back-channel logout delivered"
            );
        }
        Ok(Ok(response)) => {
            tracing::warn!(
                client = client.client_id.as_str(),
                status = response.status().as_u16(),
                "the relying party refused the logout token"
            );
        }
        Ok(Err(err)) => {
            tracing::warn!(client = client.client_id.as_str(), %err, "back-channel logout failed");
        }
        Err(_) => {
            tracing::warn!(
                client = client.client_id.as_str(),
                "back-channel logout timed out"
            );
        }
    }
}
