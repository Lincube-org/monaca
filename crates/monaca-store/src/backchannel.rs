//! The back-channel logout endpoint an application registers — R1-04.
//!
//! This module only stores the URI. Minting and delivering the logout token live in the server
//! crate, because they need the tenant signing key and the outbound HTTP client; keeping the
//! storage free of both is what lets the store crate stay transport-agnostic.

use sqlx::AssertSqlSafe;
use uuid::Uuid;

use crate::{Store, StoreError, TenantRow};

impl Store {
    /// Register the URI, or clear it when `uri` is `None`.
    ///
    /// Clearing is a `DELETE`, not a `NULL` column: "no endpoint" and "an endpoint that was erased"
    /// must be the same fact, or a later read has to know which of two spellings means absent.
    pub async fn set_client_backchannel_logout(
        &self,
        tenant: &TenantRow,
        client: Uuid,
        uri: Option<&str>,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        match uri {
            Some(uri) => {
                sqlx::query(AssertSqlSafe(String::from(
                    "INSERT INTO tenant.client_backchannel_logout (client_id, uri, updated_at)
                     VALUES ($1,$2,now())
                     ON CONFLICT (client_id) DO UPDATE SET uri = EXCLUDED.uri, updated_at = now()",
                )))
                .bind(client)
                .bind(uri)
                .execute(&pool)
                .await?;
            }
            None => {
                sqlx::query(AssertSqlSafe(String::from(
                    "DELETE FROM tenant.client_backchannel_logout WHERE client_id = $1",
                )))
                .bind(client)
                .execute(&pool)
                .await?;
            }
        }
        Ok(())
    }

    /// The URI registered for one application, if any.
    pub async fn client_backchannel_logout(
        &self,
        tenant: &TenantRow,
        client: Uuid,
    ) -> Result<Option<String>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let row: Option<(String,)> = sqlx::query_as(AssertSqlSafe(String::from(
            "SELECT uri FROM tenant.client_backchannel_logout WHERE client_id = $1",
        )))
        .bind(client)
        .fetch_optional(&pool)
        .await?;
        Ok(row.map(|(uri,)| uri))
    }

    /// Every registered endpoint, for the tenant-wide logout sweep.
    pub async fn client_backchannel_logout_all(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<(Uuid, String)>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as(AssertSqlSafe(String::from(
            "SELECT client_id, uri FROM tenant.client_backchannel_logout",
        )))
        .fetch_all(&pool)
        .await?)
    }
}
