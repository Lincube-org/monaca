//! Streaming the revocation log to verifiers — R6-04.
//!
//! Access tokens are self-contained JWTs, so a resource server cannot consult `grants.revoked_at`.
//! Before this, the only way it learned a grant had been revoked was waiting for the delegated-token
//! TTL to drain — and with multi-hop chains (R6-01) that means a revoked grant keeps working for a
//! full TTL *per remaining link*, so the deepest chain is the slowest to die.
//!
//! [`stream`] is a Server-Sent Events stream over the append-only log in `tenant.revocation_log`.
//! Three decisions carry the correctness:
//!
//! 1. **A log with a cursor, not a set.** A verifier that disconnects must be able to ask "what did I
//!    miss". A set can only answer "what is revoked now", and a revocation pruned from a set is
//!    indistinguishable from one that never happened — so a reconnecting verifier would silently keep
//!    honouring a grant it never heard was revoked. `id:` carries the monotonic `seq`, and
//!    `Last-Event-ID` (or `?since=`) resumes from it.
//!
//! 2. **The replay happens before the live phase, from the same table.** There is no in-memory ring
//!    to fall out of sync with the database, and no window between "catch up" and "subscribe" in
//!    which a revocation could be lost: the live phase is a poll of the same cursor.
//!
//! 3. **A fresh subscriber gets the history, not just the future.** `seq = 0` means "everything still
//!    unexpired" — a verifier that has just started must know about revocations that happened before
//!    it connected, or it will honour tokens the server has already killed.
//!
//! The stream polls rather than listening on a channel. A channel would be faster but only within one
//! process; with more than one instance a revocation applied on instance A would never reach a
//! verifier connected to instance B. Polling the table is the version that stays correct when the
//! deployment grows a second replica.

use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration as StdDuration;

use axum::extract::{Path, Query, State};
use axum::http::HeaderMap;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use monaca_types::{GrantId, TypedId};
use serde::Deserialize;
use serde_json::json;
use tokio_stream::wrappers::ReceiverStream;

use crate::error::{ApiError, kinds};
use crate::internal::InternalAuth;
use crate::state::AppState;

/// How often the live phase looks for new rows.
///
/// One second is the "秒级失效" the requirement asks for, and it is a single indexed range scan
/// returning nothing in the common case. Chosen over a longer interval because the cost of being
/// slow here is a revoked token that keeps working.
const POLL_INTERVAL: StdDuration = StdDuration::from_secs(1);
/// How many rows one poll may return, so a long offline period is delivered in bounded pages.
const PAGE_SIZE: i64 = 500;
/// How long the stream may go without sending anything before axum writes a comment line, so an idle
/// connection is not silently dropped by an intermediary that assumes silence means death.
const KEEP_ALIVE: StdDuration = StdDuration::from_secs(15);

/// The query string of the stream endpoint.
#[derive(Debug, Deserialize)]
pub struct StreamQuery {
    /// Resume after this `seq`. The `Last-Event-ID` header wins when both are present, because that
    /// is what an `EventSource` sends automatically and a client cannot override it from a URL.
    pub since: Option<i64>,
}

/// `GET /internal/tenants/{slug}/revocations` — R6-04.
///
/// Returns `text/event-stream`. Each event is `event: revoke` with
/// data: {"seq":N,"kind":"grant|token|agent","id":"…","expires_at":"…"}` and `id: N`.
pub async fn stream_revocations(
    _auth: InternalAuth,
    State(state): State<Arc<AppState>>,
    Path(slug): Path<String>,
    headers: HeaderMap,
    Query(query): Query<StreamQuery>,
) -> Result<Response, ApiError> {
    let tenant = state.tenant(&slug).await?;

    // `Last-Event-ID` first: an `EventSource` sends it on reconnect, and a client that also set
    // `?since=` in its original URL would otherwise resume from the stale value on every retry.
    let resume = headers
        .get("last-event-id")
        .and_then(|value| value.to_str().ok())
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .or(query.since)
        .unwrap_or(0);
    if resume < 0 {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "since must not be negative",
        ));
    }

    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(64);
    let tenant_clone = tenant.clone();
    let state_clone = Arc::clone(&state);

    tokio::spawn(async move {
        let mut cursor = resume;
        // The first poll covers both the replay and the live phase: `revocations_since` is the same
        // query either way, so there is no separate catch-up path that could disagree with the live
        // one about ordering or filtering.
        loop {
            // A quiet tenant still polls once a second. Waiting only on the query meant a
            // disconnected receiver was invisible forever when the query returned no rows. Race
            // the database operation with the receiver close signal so the task has an exit path in
            // both the active and the idle phases.
            let rows = tokio::select! {
                _ = tx.closed() => return,
                result = state_clone.store.revocations_since(&tenant_clone, cursor, PAGE_SIZE) => {
                    match result {
                        Ok(rows) => rows,
                        Err(err) => {
                            // The subscriber is told rather than left believing silence means
                            // "nothing was revoked". A verifier that sees this should treat its
                            // set as stale. `send` also resolves with an error when it disconnects.
                            tracing::warn!(%err, "revocation stream read failed");
                            if tx.send(Ok(Event::default()
                                .event("error")
                                .data(json!({ "error": "store_read_failed" }).to_string())))
                                .await
                                .is_err()
                            {
                                return;
                            }
                            continue;
                        }
                    }
                }
            };
            for row in &rows {
                let id = match row.kind.as_str() {
                    // The wire id is the typed string the rest of the system uses, so a verifier can
                    // match it against the `grant_id` claim without re-encoding a UUID.
                    "grant" => GrantId::from_uuid(row.target).to_typed_string(),
                    "agent" => monaca_types::AgentId::from_uuid(row.target).to_typed_string(),
                    _ => row.target.to_string(),
                };
                let event = Event::default()
                    .id(row.seq.to_string())
                    .event("revoke")
                    .data(
                        json!({
                            "seq": row.seq,
                            "kind": row.kind,
                            "id": id,
                            "expires_at": crate::management::ts(row.expires_at),
                            "revoked_at": crate::management::ts(row.revoked_at),
                        })
                        .to_string(),
                    );
                if tx.send(Ok(event)).await.is_err() {
                    // The subscriber went away; nothing left to do.
                    return;
                }
                cursor = row.seq;
            }
            if (rows.len() as i64) < PAGE_SIZE {
                tokio::select! {
                    _ = tx.closed() => return,
                    _ = tokio::time::sleep(POLL_INTERVAL) => {}
                }
            }
        }
    });

    Ok(Sse::new(ReceiverStream::new(rx))
        .keep_alive(KeepAlive::new().interval(KEEP_ALIVE))
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The replay page is bounded so a long-disconnected verifier cannot make one poll allocate an
    /// unbounded result set; the drain loop pages until it is caught up.
    #[test]
    fn the_replay_page_is_bounded() {
        assert_eq!(PAGE_SIZE, 500);
    }

    /// Sub-second-to-a-few-seconds is the point of the feature; a longer interval would make
    /// "秒级失效" a claim rather than behaviour.
    #[test]
    fn the_poll_interval_is_second_scale() {
        assert_eq!(POLL_INTERVAL, StdDuration::from_secs(1));
        assert!(POLL_INTERVAL < StdDuration::from_secs(5));
    }

    /// Keep-alive must be shorter than the common 30 s idle timeouts in front of the server.
    #[test]
    fn keep_alive_fits_inside_a_generic_idle_timeout() {
        assert!(KEEP_ALIVE < StdDuration::from_secs(30));
    }
}
