//! Reclaim expired authentication state and terminal delivery history in bounded transactions.

use sqlx::{PgPool, Postgres, Transaction};

use crate::{Store, StoreError, TenantRow, q};

/// At most this many rows per table are removed by one tenant visit.
pub const RETENTION_BATCH: u64 = 1_000;
/// Import reports contain account data and their idempotency guarantee is intentionally bounded.
const IMPORT_JOB_RETENTION: &str = "created_at < now() - interval '90 days'";

/// All these records become unusable at `expires_at`. A one-hour grace period also covers
/// protocol clock-skew allowances, including SAML assertion and logout replay protection.
const EXPIRING_TABLES: &[&str] = &[
    "verification_codes",
    "auth_codes",
    "par_requests",
    "social_states",
    "social_link_requests",
    "sso_states",
    "saml_states",
    "saml_assertions",
    "saml_logout_requests",
    "device_authorizations",
    "ciba_requests",
    "mcp_oauth_states",
    "revoked_access_tokens",
    "revocation_log",
    "interactions",
    "totp_enrollments",
    "passkey_challenges",
    "dpop_replays",
    "client_assertion_replays",
];

impl Store {
    /// Visit a tenant once. `SKIP LOCKED` makes concurrent instances safe, and each table commits
    /// independently so an interrupted sweep can be retried without losing completed work.
    ///
    /// Delivery history, including exhausted mail and webhook dead letters, is retained for
    /// `delivery_days`. Pending mail with usable contents and import idempotency reports remain.
    pub async fn prune_tenant_state(
        &self,
        tenant: &TenantRow,
        delivery_days: u32,
        max_mail_attempts: i32,
    ) -> Result<u64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut removed = 0;
        for table in EXPIRING_TABLES {
            removed += prune_batch(
                &pool,
                table,
                "expires_at < now() - interval '1 hour'",
                "expires_at",
            )
            .await?;
        }
        // Supported rate-limit windows are at most one day. Keeping two days also allows for
        // rolling deploys and clock skew without resetting a still-live window.
        removed += prune_batch(
            &pool,
            "rate_limit_counters",
            "window_start < now() - interval '2 days'",
            "window_start",
        )
        .await?;
        removed += prune_batch(
            &pool,
            "import_jobs",
            IMPORT_JOB_RETENTION,
            "created_at",
        )
        .await?;

        let mut tx = retention_tx(&pool).await?;
        removed += sqlx::query(
            "WITH expired AS (
                SELECT ctid FROM tenant.outbox
                WHERE created_at < now() - make_interval(days => $1)
                  AND (published_at < now() - make_interval(days => $1)
                       OR (published_at IS NULL AND attempts >= $2
                           AND COALESCE(next_attempt_at, created_at) < now() - interval '1 hour')
                       OR (topic IN ('mail.verification', 'sms.verification')
                           AND CASE WHEN jsonb_typeof(payload->'expires_at') = 'number'
                               THEN (payload->>'expires_at')::numeric
                               END < EXTRACT(EPOCH FROM now() - interval '1 hour')))
                ORDER BY created_at LIMIT $3 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM tenant.outbox AS target USING expired
             WHERE target.ctid = expired.ctid",
        )
        .bind(delivery_days.clamp(7, 3_650) as i32)
        .bind(max_mail_attempts.max(1))
        .bind(RETENTION_BATCH as i64)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        let mut tx = retention_tx(&pool).await?;
        removed += sqlx::query(
            "WITH expired AS (
                SELECT ctid FROM tenant.webhook_deliveries
                WHERE created_at < now() - make_interval(days => $1)
                  AND (replayed_at IS NULL OR replayed_at < now() - make_interval(days => $1))
                  AND (dead_lettered_at IS NULL
                       OR dead_lettered_at < now() - make_interval(days => $1))
                ORDER BY created_at LIMIT $2 FOR UPDATE SKIP LOCKED
             )
             DELETE FROM tenant.webhook_deliveries AS target USING expired
             WHERE target.ctid = expired.ctid",
        )
        .bind(delivery_days.clamp(7, 3_650) as i32)
        .bind(RETENTION_BATCH as i64)
        .execute(&mut *tx)
        .await?
        .rows_affected();
        tx.commit().await?;

        Ok(removed)
    }
}

/// A sweep must release its pool connection promptly even on a busy or unhealthy database.
async fn retention_tx(pool: &PgPool) -> Result<Transaction<'_, Postgres>, StoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL statement_timeout = '2s'")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL lock_timeout = '100ms'")
        .execute(&mut *tx)
        .await?;
    Ok(tx)
}

/// Every interpolated identifier and predicate is a source-code constant above.
async fn prune_batch(
    pool: &PgPool,
    table: &str,
    predicate: &str,
    order: &str,
) -> Result<u64, StoreError> {
    let mut tx = retention_tx(pool).await?;
    let removed = sqlx::query(q(format!(
        "WITH expired AS (
            SELECT ctid FROM tenant.{table} WHERE {predicate}
            ORDER BY {order} LIMIT {RETENTION_BATCH} FOR UPDATE SKIP LOCKED
         )
         DELETE FROM tenant.{table} AS target USING expired
         WHERE target.ctid = expired.ctid"
    )))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(removed)
}
