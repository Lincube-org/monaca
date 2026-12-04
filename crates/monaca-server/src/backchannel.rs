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

/// Mint a logout token for one application and one session.
///
/// `events` is what distinguishes this from an id_token: an RP must refuse to treat a logout token
/// as an authentication assertion, and the marker is the only thing that lets it tell them apart.
pub async fn logout_token(
    state: &Arc<AppState>,
    tenant: &monaca_store::TenantRow,
    client_id: &str,
    account: Uuid,
    session: Uuid,
) -> Result<String, String> {
    let key = state.signing_key(tenant).await.map_err(|err| err.to_string())?;
    let now = state.now().unix_timestamp();
    let claims = json!({
        "iss": tenant.issuer.clone(),
        "aud": client_id,
        "iat": now,
        // A logout token is acted on immediately or not at all; a long life would only give a
        // captured one a longer replay window.
        "exp": now + 120,
        "jti": Uuid::now_v7().to_string(),
        "sub": AccountId::from_uuid(account).to_typed_string(),
        "sid": SessionId::from_uuid(session).to_typed_string(),
        "events": { EVENTS_CLAIM: {} },
    });
    key.sign("JWT", &claims).map_err(|err| err.to_string())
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
    // §2.5: the token travels in the form body, never the query string — a query string ends up in
    // proxy logs and Referer headers, and a logout token is a bearer of the fact that a session
    // ended for that subject.
    let response = tokio::time::timeout(
        DELIVERY_TIMEOUT,
        state
            .http
            .post(&uri)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("user-agent", "monaca-backchannel-logout/0.1")
            .form(&[("logout_token", token.as_str())])
            .send(),
    )
    .await;
    match response {
        Ok(Ok(response)) if response.status().is_success() => {
            tracing::info!(client = client.client_id.as_str(), "back-channel logout delivered");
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
            tracing::warn!(client = client.client_id.as_str(), "back-channel logout timed out");
        }
    }
}
