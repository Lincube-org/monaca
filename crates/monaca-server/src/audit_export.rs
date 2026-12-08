//! Audit export — R10-01.
//!
//! `GET /v1/audit/export` and `GET /v1/orgs/{org}/audit/export` publish a contiguous range of one
//! chain as NDJSON, for archiving or for feeding a SIEM. The format is chosen so the recipient can
//! check it without trusting this server:
//!
//! ```text
//! {"kind":"manifest", …}                                          exactly one, first line
//! {"kind":"record","seq":N,"event":{…},"prev_hash":"…","hash":"…"}  N times, ascending seq
//! {"kind":"trailer", …}                                           exactly one, last line
//! ```
//!
//! The `event` member is **byte-for-byte the canonical input** — the [`AuditEvent`] as it was
//! hashed, with `grant_id`/`jti` omitted when null exactly as §8.2's serialization omits them. That
//! is why the export does not reuse the list endpoints' `audit_json` shape: that shape always emits
//! `grant_id` and `jti`, possibly as `null`, and RFC 8785 treats `{"a":null}` and `{}` as different
//! bytes. A recipient who took the list shape, stripped the chain fields and re-canonicalized would
//! compute a digest that never matches, and would blame the chain instead of the serializer.
//!
//! The export is read-only by construction: it reads inside a transaction it rolls back, exactly as
//! the list endpoints do, so taking an export cannot change the head it reports.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use monaca_audit::{ChainHead, verify_range};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::AppState;
use crate::error::{ApiError, kinds};
use crate::management::{ManagementAccess, ManagementFamily, authorize_admin_family};

/// How many records one export may contain.
///
/// A bound is not a limitation to apologise for: an unbounded export of a long-lived chain would
/// build the entire body in memory before sending it, and the failure mode would be an OOM on the
/// identity server rather than a slow download. A caller exporting more walks the chain with `from`.
pub const EXPORT_MAX_RECORDS: i64 = 5_000;

/// The `from`/`to` bounds of an export.
#[derive(Debug, Clone, Deserialize)]
pub struct ExportQuery {
    /// First `seq` to export, inclusive. Defaults to 1.
    pub from: Option<i64>,
    /// Last `seq` to export, inclusive. Defaults to the chain head.
    pub to: Option<i64>,
}

/// `GET /v1/audit/export` — the tenant chain as NDJSON — R10-01.
pub async fn export_tenant_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Audit,
    )
    .await?;
    let mut tx = state.store.begin_tenant(&tenant).await?;
    let rendered = render_export(&state, &mut *tx, "tenant", &tenant.slug, 1, &query).await;
    // Rolled back, not committed: an export must not be able to look like a write, and a read that
    // could commit is a read someone will eventually make write.
    tx.rollback().await?;
    Ok(rendered?)
}

/// `GET /v1/orgs/{org}/audit/export` — one org chain as NDJSON — R10-01.
pub async fn export_org_audit(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(org): Path<String>,
    Query(query): Query<ExportQuery>,
) -> Result<Response, ApiError> {
    let (tenant, _) = authorize_admin_family(
        &state,
        &headers,
        ManagementAccess::Read,
        ManagementFamily::Audit,
    )
    .await?;
    let org = state.store.org_by_slug(&tenant, &org).await?;
    let ctx = org.ctx(&tenant);
    let mut tx = state.store.begin_org(&ctx).await?;
    let rendered = render_export(&state, &mut *tx, &ctx.schema_name, &org.slug, 1, &query).await;
    tx.rollback().await?;
    Ok(rendered?)
}

/// Build the NDJSON body for one range.
///
/// `schema` names the chain's schema; every chain is `seq`-addressed the same way, which is why the
/// tenant and org variants share this body and differ only in how they were authorized.
async fn render_export(
    state: &Arc<AppState>,
    conn: &mut sqlx::PgConnection,
    schema: &str,
    chain: &str,
    genesis_seq: i64,
    query: &ExportQuery,
) -> Result<Response, ApiError> {
    let head = state.store.audit_head(conn, schema).await?;

    // A caller who names both bounds and gets them backwards has made a mistake worth reporting.
    // A range that comes out backwards *because of clamping* is different: `?from=1` on a tenant
    // with an empty chain clamps `to` to 0, and answering `400` there would tell an operator that
    // exporting a brand-new tenant's (empty) audit log is invalid. It exports zero records instead.
    if let (Some(from), Some(to)) = (query.from, query.to)
        && to < from
    {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            "`to` must not be earlier than `from`",
        ));
    }

    let from = query.from.unwrap_or(genesis_seq).max(genesis_seq);
    let to = query.to.unwrap_or(head.seq).min(head.seq);
    let empty = to < from;
    if !empty && to - from + 1 > EXPORT_MAX_RECORDS {
        return Err(ApiError::problem(
            kinds::INVALID_REQUEST,
            format!(
                "one export carries at most {EXPORT_MAX_RECORDS} records; \
                 page with `from` after the previous export's `last_seq`"
            ),
        ));
    }

    let rows = if empty {
        Vec::new()
    } else {
        state.store.audit_rows(conn, schema, from, to).await?
    };

    // The anchor is the digest of the row *before* the range, so a recipient can prove the range was
    // not lifted out of some other chain. Reading it is one row and only needed when the range does
    // not start the chain.
    let anchor = if from > genesis_seq {
        let previous = state
            .store
            .audit_rows(conn, schema, from - 1, from - 1)
            .await?;
        previous.first().map(|row| digest(&row.hash))
    } else {
        None
    };

    let stored: Vec<monaca_audit::StoredEvent> =
        rows.iter().map(|row| row.stored_event()).collect();
    let integrity = verify_range(&stored, anchor);

    let mut body = String::new();
    body.push_str(&manifest_json(
        chain,
        from,
        to,
        rows.len(),
        &head,
        &integrity,
        None,
    ));
    body.push('\n');

    // The trailer's digest covers the exact bytes of every record line, in order, each followed by
    // its newline — so a recipient can detect a truncated file or a changed byte without parsing.
    let mut records = Sha256::new();
    let mut last_seq = None;
    for row in &rows {
        let line = record_json(row);
        records.update(line.as_bytes());
        records.update(b"\n");
        body.push_str(&line);
        body.push('\n');
        last_seq = Some(row.seq);
    }
    body.push_str(
        &json!({
            "kind": "trailer",
            "records": rows.len(),
            "first_seq": rows.first().map(|row| row.seq),
            "last_seq": last_seq,
            "records_sha256": hex::encode(records.finalize()),
        })
        .to_string(),
    );
    body.push('\n');

    let mut response = (StatusCode::OK, body).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-ndjson"),
    );
    // An export of audit data should never be cached by anything in between.
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// One record line: the canonical event, plus the chain fields §8.2 excludes from it.
///
/// `event` is serialized from [`AuditEvent`] itself rather than rebuilt by hand, so the omission
/// rules for `grant_id`/`jti` come from the same `serde` attributes the hash was computed under.
fn record_json(row: &monaca_store::AuditRow) -> String {
    let event = row.stored_event().event;
    json!({
        "kind": "record",
        "seq": row.seq,
        "prev_hash": hex::encode(&row.prev_hash),
        "hash": hex::encode(&row.hash),
        "event": event,
    })
    .to_string()
}

/// The manifest line.
fn manifest_json(
    chain: &str,
    from: i64,
    to: i64,
    records: usize,
    head: &ChainHead,
    integrity: &monaca_audit::RangeIntegrity,
    next: Option<i64>,
) -> String {
    json!({
        "kind": "manifest",
        "version": 1,
        "chain": chain,
        "from_seq": from,
        "to_seq": to,
        "records": records,
        // The server's *claim* about its head, published next to the material to check it against.
        // It is not evidence on its own: see `algorithm` and the note in docs/contracts/m0.md §8.5.
        "head": { "seq": head.seq, "hash": head.hash_hex() },
        "integrity": integrity.to_json(),
        // How to recompute a record's digest, so a recipient needs no Monaca code to verify:
        // sha256 over the previous digest's raw 32 bytes followed by the RFC 8785 bytes of `event`.
        "algorithm": "sha256(prev_hash_bytes || JCS(event))",
        "hash_encoding": "lowercase hex, 64 characters",
        "genesis_prev_hash": "0".repeat(64),
        "next": next,
    })
    .to_string()
}

/// A stored digest as `[u8; 32]`, zero-padded if the column ever holds something else.
fn digest(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let len = bytes.len().min(32);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use monaca_audit::AuditEvent;

    /// A well-formed event, built through the constructors rather than as a literal: typed ids are
    /// a 26-character base32 suffix, so a hand-written `evt_<uuid>` is rejected — which is exactly
    /// what a first draft of this test did, and the parser was right to refuse it.
    fn fixture_event() -> AuditEvent {
        use monaca_types::{AccountId, EventId, TenantId, TypedId};
        use time::OffsetDateTime;

        AuditEvent {
            id: EventId::from_uuid(
                uuid::Uuid::parse_str("00000000-0000-7000-8000-000000000000").expect("uuid"),
            ),
            at: OffsetDateTime::from_unix_timestamp(1_767_225_600).expect("timestamp"),
            action: "account.created".into(),
            actor_chain: vec![monaca_audit::AuditActor::tenant(TenantId::from_uuid(
                uuid::Uuid::parse_str("01890a5d-ac96-774b-bcce-b302099a8057").expect("uuid"),
            ))],
            subject: monaca_audit::AuditSubject {
                subject_type: monaca_audit::AuditActorType::Account,
                id: Some(
                    AccountId::from_uuid(
                        uuid::Uuid::parse_str("01890a5d-ac96-774b-bcce-b302099a8058")
                            .expect("uuid"),
                    )
                    .to_typed_string(),
                ),
            },
            decision: monaca_audit::AuditDecision::Allow,
            grant_id: None,
            jti: None,
            payload: json!({}),
        }
    }

    /// The hashing rule the manifest advertises must be the rule the crate implements — a manifest
    /// that documents the wrong algorithm is worse than one that documents none.
    #[test]
    fn the_advertised_algorithm_recomputes_a_real_digest() {
        use monaca_audit::{GENESIS_HASH, chain_hash, hash_hex};

        let event = fixture_event();

        let expected = chain_hash(&GENESIS_HASH, &event).expect("hashes");
        // Recompute the way the manifest tells a third party to: JCS bytes of the event, prepended
        // with the previous digest's raw bytes, hashed once with SHA-256.
        let jcs = monaca_audit::canonical_bytes(&event).expect("canonicalizes");
        let mut recalculated = Sha256::new();
        recalculated.update(GENESIS_HASH);
        recalculated.update(&jcs);
        // `GenericArray<u8, U32>` has no usable `Into<[u8; 32]>` here (see `monaca_audit::chain`),
        // so copy out of the slice the way the crate itself does.
        let finalized = recalculated.finalize();
        let mut recalculated = [0u8; 32];
        recalculated.copy_from_slice(finalized.as_slice());

        assert_eq!(hash_hex(&recalculated), hash_hex(&expected));
    }

    /// The record's `event` member must omit `grant_id`/`jti` when they are absent, because RFC 8785
    /// distinguishes an absent member from a null one — this is the whole reason the export does not
    /// reuse the list endpoints' shape.
    #[test]
    fn a_record_omits_absent_chain_optional_members() {
        let event = fixture_event();
        let value = serde_json::to_value(&event).expect("serializes");
        assert!(
            value.get("grant_id").is_none(),
            "an absent grant_id must not serialize as null"
        );
        assert!(
            value.get("jti").is_none(),
            "an absent jti must not serialize as null"
        );
    }

    #[test]
    fn the_manifest_states_the_head_and_the_algorithm() {
        let head = ChainHead {
            seq: 7,
            hash: [0xab; 32],
        };
        let integrity = monaca_audit::RangeIntegrity {
            records: 0,
            hashes_match: true,
            links_match: true,
            first_broken: None,
        };
        let parsed: serde_json::Value =
            serde_json::from_str(&manifest_json("tenant", 1, 7, 0, &head, &integrity, None))
                .expect("manifest is JSON");
        assert_eq!(parsed["kind"], "manifest");
        assert_eq!(parsed["head"]["seq"], 7);
        assert_eq!(parsed["head"]["hash"], "ab".repeat(32));
        assert_eq!(parsed["algorithm"], "sha256(prev_hash_bytes || JCS(event))");
        assert_eq!(parsed["genesis_prev_hash"], "0".repeat(64));
        assert_eq!(parsed["integrity"]["hashes_match"], true);
    }
}
