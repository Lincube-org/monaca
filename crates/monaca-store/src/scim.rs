//! SCIM-side account metadata — R3-01.
//!
//! `externalId` is the identity provider's own correlation id. It belongs to the SCIM surface, not
//! to the account, so it lives in its own table and the account row every other query reads stays
//! untouched.

use monaca_types::AccountId;
use sqlx::{FromRow, PgConnection};

use crate::provision::TenantRow;
use crate::repo::{AccountRow, unique_conflict};
use crate::{Store, StoreError};

#[derive(Debug, FromRow)]
struct ScimAccountPageRow {
    id: uuid::Uuid,
    primary_email: String,
    display_name: String,
    avatar_url: Option<String>,
    state: String,
    is_tenant_admin: bool,
    created_at: time::OffsetDateTime,
    external_id: Option<String>,
}

impl Store {
    /// The provider's correlation id for an account, when one was recorded.
    pub async fn scim_external_id(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_scalar(
            "SELECT external_id FROM tenant.scim_user_external_ids WHERE account_id = $1",
        )
        .bind(account_id.uuid())
        .fetch_optional(&pool)
        .await?)
    }

    /// Store or clear an account's `externalId`.
    pub async fn set_scim_external_id(
        &self,
        tenant: &TenantRow,
        account_id: AccountId,
        external_id: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("SET LOCAL search_path = tenant")
            .execute(&mut *tx)
            .await?;
        set_scim_external_id_tx(&mut *tx, account_id, external_id).await?;
        tx.commit().await?;
        Ok(())
    }

    /// The account an identity provider's correlation id names, if any.
    ///
    /// `externalId eq "…"` is the other lookup an IdP performs before provisioning, and answering it
    /// locally is the difference between one user and a duplicate with the same correlation id.
    pub async fn account_by_scim_external_id(
        &self,
        tenant: &TenantRow,
        external_id: &str,
    ) -> Result<Option<AccountRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.avatar_url, a.state,
                    a.is_tenant_admin, a.created_at
             FROM tenant.scim_user_external_ids s
             JOIN tenant.accounts a ON a.id = s.account_id
             WHERE s.external_id = $1",
        )
        .bind(external_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// One page of accounts ordered by email, plus the size of the whole set (SCIM paging).
    pub async fn scim_accounts_page(
        &self,
        tenant: &TenantRow,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<AccountRow>, i64), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let total: (i64,) = sqlx::query_as("SELECT count(*) FROM tenant.accounts")
            .fetch_one(&pool)
            .await?;
        let rows = sqlx::query_as::<_, AccountRow>(
            "SELECT id, primary_email, display_name, avatar_url, state, is_tenant_admin, created_at
             FROM tenant.accounts
             ORDER BY primary_email, id
             OFFSET $1 LIMIT $2",
        )
        .bind(offset)
        .bind(limit)
        .fetch_all(&pool)
        .await?;
        Ok((rows, total.0))
    }

    /// One page of SCIM users and their external ids, loaded without per-account lookups.
    pub async fn scim_users_page(
        &self,
        tenant: &TenantRow,
        offset: i64,
        limit: i64,
    ) -> Result<(Vec<(AccountRow, Option<String>)>, i64), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let total: (i64,) = sqlx::query_as("SELECT count(*) FROM tenant.accounts")
            .fetch_one(&pool)
            .await?;
        let rows = sqlx::query_as::<_, ScimAccountPageRow>(
            "SELECT a.id, a.primary_email, a.display_name, a.avatar_url, a.state,
                    a.is_tenant_admin, a.created_at, s.external_id
             FROM tenant.accounts a
             LEFT JOIN tenant.scim_user_external_ids s ON s.account_id = a.id
             ORDER BY a.primary_email, a.id
             OFFSET $1 LIMIT $2",
        )
        .bind(offset.max(0))
        .bind(limit.clamp(1, 200))
        .fetch_all(&pool)
        .await?;
        Ok((
            rows.into_iter()
                .map(|row| {
                    (
                        AccountRow {
                            id: row.id,
                            primary_email: row.primary_email,
                            display_name: row.display_name,
                            avatar_url: row.avatar_url,
                            state: row.state,
                            is_tenant_admin: row.is_tenant_admin,
                            created_at: row.created_at,
                        },
                        row.external_id,
                    )
                })
                .collect(),
            total.0,
        ))
    }

    /// The same write on a caller's transaction, so a user and its `externalId` are one commit.
    pub async fn set_scim_external_id_tx(
        &self,
        tx: &mut PgConnection,
        account_id: AccountId,
        external_id: Option<&str>,
    ) -> Result<(), StoreError> {
        set_scim_external_id_tx(tx, account_id, external_id).await
    }
}

async fn set_scim_external_id_tx(
    tx: &mut PgConnection,
    account_id: AccountId,
    external_id: Option<&str>,
) -> Result<(), StoreError> {
    match external_id {
        Some(value) => {
            sqlx::query(
                "INSERT INTO tenant.scim_user_external_ids (account_id, external_id)
                 VALUES ($1,$2)
                 ON CONFLICT (account_id) DO UPDATE
                   SET external_id = EXCLUDED.external_id, updated_at = now()",
            )
            .bind(account_id.uuid())
            .bind(value)
            .execute(&mut *tx)
            .await
            .map_err(|err| unique_conflict(err, "scim_external_id"))?;
        }
        None => {
            sqlx::query("DELETE FROM tenant.scim_user_external_ids WHERE account_id = $1")
                .bind(account_id.uuid())
                .execute(&mut *tx)
                .await?;
        }
    }
    Ok(())
}
