//! Workload identity federation trust rows — R4-06, ADR-0009.
//!
//! One row binds an external platform (issuer + the audience this deployment expects) to exactly
//! one agent. `jwks_uri` comes from tenant configuration only: a token's own `jku` is never fetched,
//! because that would turn the token endpoint into an SSRF primitive with a signed wrapper.

use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::provision::TenantRow;
use crate::{Store, StoreError, q};

/// One trust relationship in `tenant.workload_trust`.
#[derive(Debug, Clone, FromRow)]
pub struct WorkloadTrustRow {
    /// Row id.
    pub id: Uuid,
    /// The exact `iss` the platform stamps.
    pub issuer: String,
    /// Where the platform publishes its signing keys.
    pub jwks_uri: String,
    /// The `aud` this deployment expects.
    pub audience: String,
    /// The agent the exchange impersonates.
    pub agent_id: Uuid,
    /// The grant the minted token is bound to. An agent token here is always grant-scoped.
    pub grant_id: Uuid,
    /// Operator switch; a disabled row refuses before any verification.
    pub enabled: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

/// The fields a caller supplies when a trust relationship is created.
pub struct NewWorkloadTrust<'a> {
    /// Exact issuer string.
    pub issuer: &'a str,
    /// JWKS URL the issuer publishes.
    pub jwks_uri: &'a str,
    /// Expected audience.
    pub audience: &'a str,
    /// The agent this relationship impersonates.
    pub agent_id: Uuid,
    /// The grant whose permissions a minted token carries.
    pub grant_id: Uuid,
    /// Whether the row may authenticate anyone. Registering a disabled row is how an operator
    /// stages a relationship before the platform is ready to use it.
    pub enabled: bool,
}

const COLUMNS: &str =
    "id, issuer, jwks_uri, audience, agent_id, grant_id, enabled, created_at";

impl Store {
    /// Register a trust relationship. A duplicate `(issuer, audience)` is a constraint error.
    pub async fn insert_workload_trust(
        &self,
        tenant: &TenantRow,
        new: NewWorkloadTrust<'_>,
    ) -> Result<WorkloadTrustRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row = sqlx::query_as::<_, WorkloadTrustRow>(q(format!(
            "INSERT INTO tenant.workload_trust
               (id, issuer, jwks_uri, audience, agent_id, grant_id, enabled)
             VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING {COLUMNS}"
        )))
        .bind(Uuid::now_v7())
        .bind(new.issuer)
        .bind(new.jwks_uri)
        .bind(new.audience)
        .bind(new.agent_id)
        .bind(new.grant_id)
        .bind(new.enabled)
        .fetch_one(&pool)
        .await?;
        Ok(row)
    }

    /// Every trust relationship in the tenant, ordered for a stable listing.
    pub async fn workload_trusts(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<WorkloadTrustRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WorkloadTrustRow>(q(format!(
            "SELECT {COLUMNS} FROM tenant.workload_trust ORDER BY issuer, audience"
        )))
        .fetch_all(&pool)
        .await?)
    }

    /// The row an assertion's `(iss, aud)` resolves to, if the tenant registered one.
    pub async fn workload_trust_for(
        &self,
        tenant: &TenantRow,
        issuer: &str,
        audience: &str,
    ) -> Result<Option<WorkloadTrustRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, WorkloadTrustRow>(q(format!(
            "SELECT {COLUMNS} FROM tenant.workload_trust WHERE issuer = $1 AND audience = $2"
        )))
        .bind(issuer)
        .bind(audience)
        .fetch_optional(&pool)
        .await?)
    }

    /// Remove a trust relationship; false when the row does not exist.
    pub async fn delete_workload_trust(
        &self,
        tenant: &TenantRow,
        id: Uuid,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.workload_trust WHERE id = $1")
            .bind(id)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() == 1)
    }
}
