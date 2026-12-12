//! LDAP/AD connectors — R3-02, ADR-0008.
//!
//! One row per directory connection, and one email domain per row. The schema's
//! UNIQUE constraints are the authority on both names and domains: the pre-checks below exist only
//! to report which value was taken, and a concurrent claim is still answered by the constraint
//! (mapped by [`unique_conflict`]) rather than by a prior SELECT.
//!
//! The bind credential is opaque sealed bytes here. This module never sees, derives or logs the
//! plaintext; opening it belongs to the server's tenant-DEK path, and the API only ever exposes
//! whether one is present.

use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::provision::TenantRow;
use crate::repo::unique_conflict;
use crate::{Store, StoreError};

/// One LDAP/AD connector in `tenant.ldap_connectors`.
#[derive(Debug, Clone, FromRow)]
pub struct LdapConnectorRow {
    /// `ldap_connectors.id`.
    pub id: Uuid,
    /// The slug the management API addresses, unique within the tenant.
    pub name: String,
    /// Human-readable label shown in the console.
    pub display_name: String,
    /// `ldap://` or `ldaps://` URL.
    pub url: String,
    /// The service account used to search the directory.
    pub bind_dn: String,
    /// The service account password, sealed under the tenant DEK (ADR-0008 §8).
    pub bind_password_sealed: Vec<u8>,
    /// The search base.
    pub base_dn: String,
    /// The single-equality filter template with one `{email}` placeholder (ADR-0008 §5).
    pub user_filter: String,
    /// The attribute read from the matched entry as the account's email.
    pub email_attribute: String,
    /// The lower-case email domain this connector owns; UNIQUE across the tenant.
    pub domain: String,
    /// Whether StartTLS was requested: the plaintext connection is upgraded before the bind.
    pub use_start_tls: bool,
    /// PEM of the CA that signs the directory's certificate. `None` uses the bundled Mozilla roots.
    pub tls_ca_pem: Option<String>,
    /// Whether the connector may authenticate anyone at all.
    pub enabled: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last write time.
    pub updated_at: OffsetDateTime,
}

/// The fields a caller supplies when a connector is created.
pub struct NewLdapConnector<'a> {
    /// Slug used by the API path and the sign-in page.
    pub name: &'a str,
    /// Human-readable label.
    pub display_name: &'a str,
    /// Directory URL.
    pub url: &'a str,
    /// Service-account DN.
    pub bind_dn: &'a str,
    /// Sealed service-account password.
    pub bind_password_sealed: &'a [u8],
    /// Search base.
    pub base_dn: &'a str,
    /// Filter template with one `{email}` placeholder.
    pub user_filter: &'a str,
    /// Email attribute read from the entry.
    pub email_attribute: &'a str,
    /// The owned email domain.
    pub domain: &'a str,
    /// StartTLS request: the plaintext connection is upgraded before the bind.
    pub use_start_tls: bool,
    /// PEM of the CA that signs the directory's certificate, or `None` to keep the stored one.
    pub tls_ca_pem: Option<&'a str>,
    /// Whether the connector is usable.
    pub enabled: bool,
}

/// A replacement for every editable field of a connector.
///
/// `bind_password_sealed: None` keeps the stored credential: an administrator editing the base DN
/// must not have to re-enter the service password, and the GET that would show it does not exist.
pub struct LdapConnectorUpdate<'a> {
    /// Human-readable label.
    pub display_name: &'a str,
    /// Directory URL.
    pub url: &'a str,
    /// Service-account DN.
    pub bind_dn: &'a str,
    /// Sealed password, or `None` to keep the current one.
    pub bind_password_sealed: Option<&'a [u8]>,
    /// Search base.
    pub base_dn: &'a str,
    /// Filter template with one `{email}` placeholder.
    pub user_filter: &'a str,
    /// Email attribute read from the entry.
    pub email_attribute: &'a str,
    /// The owned email domain.
    pub domain: &'a str,
    /// StartTLS request: the plaintext connection is upgraded before the bind.
    pub use_start_tls: bool,
    /// PEM of the CA that signs the directory's certificate, or `None` to keep the stored one.
    pub tls_ca_pem: Option<&'a str>,
    /// Whether the connector is usable.
    pub enabled: bool,
}

const COLUMNS: &str = "id, name, display_name, url, bind_dn, bind_password_sealed, base_dn, \
                       user_filter, email_attribute, domain, use_start_tls, tls_ca_pem, enabled, \
                       created_at, updated_at";

impl Store {
    /// Every connector the tenant configured, ordered by slug.
    pub async fn ldap_connectors(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<LdapConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(
            sqlx::query_as::<_, LdapConnectorRow>(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} FROM tenant.ldap_connectors ORDER BY name"
            )))
            .fetch_all(&pool)
            .await?,
        )
    }

    /// One connector by its slug, if it exists.
    pub async fn ldap_connector(
        &self,
        tenant: &TenantRow,
        name: &str,
    ) -> Result<Option<LdapConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(
            sqlx::query_as::<_, LdapConnectorRow>(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} FROM tenant.ldap_connectors WHERE name = $1"
            )))
            .bind(name)
            .fetch_optional(&pool)
            .await?,
        )
    }

    /// The connector that owns `domain` — the routing lookup of ADR-0008 §4.
    ///
    /// A disabled row is still returned: the caller must be able to tell "no connector owns this
    /// domain" (fall through to the local password) from "the owner is switched off" (fail closed).
    pub async fn ldap_connector_for_domain(
        &self,
        tenant: &TenantRow,
        domain: &str,
    ) -> Result<Option<LdapConnectorRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(
            sqlx::query_as::<_, LdapConnectorRow>(sqlx::AssertSqlSafe(format!(
                "SELECT {COLUMNS} FROM tenant.ldap_connectors WHERE domain = lower($1) LIMIT 1"
            )))
            .bind(domain)
            .fetch_optional(&pool)
            .await?,
        )
    }

    /// Create a connector.
    ///
    /// A duplicate slug or domain is `AlreadyExists`; the schema's UNIQUE constraints are what
    /// actually decide, and the pre-checks only name the taken value in the common sequential case.
    pub async fn create_ldap_connector(
        &self,
        tenant: &TenantRow,
        event: &monaca_audit::AuditEvent,
        new: &NewLdapConnector<'_>,
    ) -> Result<LdapConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        let slug_taken: Option<(String,)> =
            sqlx::query_as("SELECT name FROM tenant.ldap_connectors WHERE name = $1")
                .bind(new.name)
                .fetch_optional(&mut *tx)
                .await?;
        if slug_taken.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "connector",
            });
        }
        let domain_taken: Option<(String,)> =
            sqlx::query_as("SELECT name FROM tenant.ldap_connectors WHERE domain = $1")
                .bind(new.domain)
                .fetch_optional(&mut *tx)
                .await?;
        if domain_taken.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "email domain",
            });
        }

        let row = sqlx::query_as::<_, LdapConnectorRow>(sqlx::AssertSqlSafe(format!(
            "INSERT INTO tenant.ldap_connectors
                (id, name, display_name, url, bind_dn, bind_password_sealed, base_dn,
                 user_filter, email_attribute, domain, use_start_tls, tls_ca_pem, enabled)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)
             RETURNING {COLUMNS}"
        )))
        .bind(Uuid::now_v7())
        .bind(new.name)
        .bind(new.display_name)
        .bind(new.url)
        .bind(new.bind_dn)
        .bind(new.bind_password_sealed)
        .bind(new.base_dn)
        .bind(new.user_filter)
        .bind(new.email_attribute)
        .bind(new.domain)
        .bind(new.use_start_tls)
        .bind(new.tls_ca_pem)
        .bind(new.enabled)
        .fetch_one(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "connector"))?;

        self.audit_append(&mut *tx, "tenant", event).await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Replace every editable field, keeping the stored secret when `update.bind_password_sealed`
    /// is `None`. A missing slug is `NotFound`, not a silent upsert.
    pub async fn update_ldap_connector(
        &self,
        tenant: &TenantRow,
        name: &str,
        update: &LdapConnectorUpdate<'_>,
    ) -> Result<LdapConnectorRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        // The slug is the row's identity in the API path and cannot be edited, so only the domain
        // can collide with another row here.
        let domain_taken: Option<(String,)> = sqlx::query_as(
            "SELECT name FROM tenant.ldap_connectors WHERE domain = $1 AND name <> $2",
        )
        .bind(update.domain)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        if domain_taken.is_some() {
            return Err(StoreError::AlreadyExists {
                entity: "email domain",
            });
        }

        let row = sqlx::query_as::<_, LdapConnectorRow>(sqlx::AssertSqlSafe(format!(
            "UPDATE tenant.ldap_connectors
             SET display_name = $1, url = $2, bind_dn = $3, base_dn = $4, user_filter = $5,
                 email_attribute = $6, domain = $7, use_start_tls = $8, enabled = $9,
                 bind_password_sealed = COALESCE($10, bind_password_sealed),
                 tls_ca_pem = COALESCE($11, tls_ca_pem), updated_at = now()
             WHERE name = $12
             RETURNING {COLUMNS}"
        )))
        .bind(update.display_name)
        .bind(update.url)
        .bind(update.bind_dn)
        .bind(update.base_dn)
        .bind(update.user_filter)
        .bind(update.email_attribute)
        .bind(update.domain)
        .bind(update.use_start_tls)
        .bind(update.enabled)
        .bind(update.bind_password_sealed)
        .bind(update.tls_ca_pem)
        .bind(name)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|err| unique_conflict(err, "connector"))?;

        let Some(row) = row else {
            return Err(StoreError::NotFound {
                entity: "connector",
                id: name.to_owned(),
            });
        };
        tx.commit().await?;
        Ok(row)
    }

    /// Delete a connector by slug. `false` means it did not exist.
    /// Delete a directory and record it in one transaction.
    pub async fn delete_ldap_connector(
        &self,
        tenant: &TenantRow,
        name: &str,
        event: Option<&monaca_audit::AuditEvent>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let affected = sqlx::query("DELETE FROM tenant.ldap_connectors WHERE name = $1")
            .bind(name)
            .execute(&mut *tx)
            .await?
            .rows_affected();
        if affected > 0
            && let Some(event) = event
        {
            self.audit_append(&mut *tx, "tenant", event).await?;
        }
        tx.commit().await?;
        Ok(affected > 0)
    }
}
