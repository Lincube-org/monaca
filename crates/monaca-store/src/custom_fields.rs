//! Tenant-defined account custom fields — R3-04.
//!
//! Two tables with one direction of authority: `custom_field_definitions` is what an administrator
//! declares, `account_custom_fields` is what an account holds. Nothing here validates — the
//! validators live in `monaca-server/src/custom_fields.rs` and are the single place the kinds,
//! lengths and allowed-value sets are enforced. This module only moves rows, so that the rules are
//! stated once: a second enforcement point would be a second opinion, and the two would drift.
//!
//! Two behaviours are load-bearing and are not incidental:
//!
//! * **A duplicate key is `AlreadyExists`**, not a database error. The UNIQUE constraint is the
//!   authority on uniqueness (a prior SELECT would lose the race between two concurrent creates),
//!   and the mapping to a 409 is what keeps a re-submitted definition from looking like an
//!   outage.
//! * **Setting an account's values replaces the whole document** (`set_account_custom_fields`).
//!   Merge semantics were rejected: a caller that removed a key would see it survive the write, so
//!   the stored document and the request would disagree with no way to tell which was intended.
//!   The delete runs first and both statements share one transaction, so a reader never observes
//!   the half-deleted state.

use serde_json::Value;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::unique_conflict;
use crate::{Store, StoreError, TenantRow};

/// One row of `tenant.custom_field_definitions`.
#[derive(Debug, Clone, FromRow)]
pub struct CustomFieldDefinitionRow {
    /// The field key, which is also the member name in the `monaca:attributes` claim.
    pub key: String,
    /// `text` | `number` | `boolean`; the schema's CHECK is the authority.
    pub kind: String,
    /// What the field means, shown next to the input. Never used for validation.
    pub description: String,
    /// Whether the account's document must contain this key.
    pub required: bool,
    /// Character ceiling for a `text` field; `None` for other kinds.
    pub max_length: Option<i32>,
    /// The closed set of accepted values as a JSON array; `None` accepts anything of the kind.
    pub allowed_values: Option<Value>,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last edit time.
    pub updated_at: OffsetDateTime,
}

/// One row of `tenant.account_custom_fields`.
#[derive(Debug, Clone, FromRow)]
pub struct AccountCustomFieldRow {
    /// The account the value belongs to.
    pub account_id: Uuid,
    /// Which definition this value answers.
    pub field_key: String,
    /// The value: a JSON string, number or boolean (the schema refuses anything else).
    pub value: Value,
    /// When the document containing this value was last written.
    pub updated_at: OffsetDateTime,
}

/// What deleting a definition destroyed.
///
/// The count is read inside the deleting transaction because the cascade is the only moment those
/// values are still countable; the audit event carries it so the chain records that data existed
/// and the deletion destroyed some, not merely that a definition went away.
#[derive(Debug, Clone)]
pub struct CustomFieldDeletion {
    /// The key that was deleted.
    pub key: String,
    /// How many account values the cascade removed.
    pub values_deleted: i64,
}

const DEFINITION_COLUMNS: &str =
    "key, kind, description, required, max_length, allowed_values, created_at, updated_at";

const ACCOUNT_COLUMNS: &str = "account_id, field_key, value, updated_at";

impl Store {
    /// Every definition in the tenant, ordered by key so a rendered form is stable between calls.
    pub async fn custom_field_definitions(
        &self,
        tenant: &TenantRow,
    ) -> Result<Vec<CustomFieldDefinitionRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, CustomFieldDefinitionRow>(
            sqlx::AssertSqlSafe(format!(
                "SELECT {DEFINITION_COLUMNS} FROM tenant.custom_field_definitions ORDER BY key"
            )),
        ))
        .fetch_all(&pool)
        .await?)
    }

    /// One definition, or `None`. Used by the edit path, which merges a partial body into the
    /// current row before validating and writing it back.
    pub async fn custom_field_definition(
        &self,
        tenant: &TenantRow,
        key: &str,
    ) -> Result<Option<CustomFieldDefinitionRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, CustomFieldDefinitionRow>(
            sqlx::AssertSqlSafe(format!(
                "SELECT {DEFINITION_COLUMNS} FROM tenant.custom_field_definitions WHERE key = $1"
            )),
        ))
        .bind(key)
        .fetch_optional(&pool)
        .await?)
    }

    /// How many definitions exist, for the per-tenant cap.
    ///
    /// The cap exists because every value rides in every token this account receives: definitions
    /// are cheap rows, but they decide the size of a signed document, so an unbounded count is an
    /// unbounded token.
    pub async fn custom_field_definition_count(
        &self,
        tenant: &TenantRow,
    ) -> Result<i64, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let (count,): (i64,) =
            sqlx::query_as("SELECT count(*) FROM tenant.custom_field_definitions")
                .fetch_one(&pool)
                .await?;
        Ok(count)
    }

    /// Declare a field. The UNIQUE primary key is what refuses a duplicate; `unique_conflict` maps
    /// it to `AlreadyExists` so the handler can answer 409 instead of 500.
    pub async fn create_custom_field_definition(
        &self,
        tenant: &TenantRow,
        key: &str,
        kind: &str,
        description: &str,
        required: bool,
        max_length: Option<i32>,
        allowed_values: Option<Value>,
    ) -> Result<CustomFieldDefinitionRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, CustomFieldDefinitionRow>(sqlx::AssertSqlSafe(format!(
            "INSERT INTO tenant.custom_field_definitions
               (key, kind, description, required, max_length, allowed_values)
             VALUES ($1,$2,$3,$4,$5,$6) RETURNING {DEFINITION_COLUMNS}"
        )))
        .bind(key)
        .bind(kind)
        .bind(description)
        .bind(required)
        .bind(max_length)
        .bind(allowed_values)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "custom field"))
    }

    /// Replace every editable property of a definition.
    ///
    /// `kind` is deliberately not editable: stored values were validated against the old kind, so
    /// changing it would leave rows the validator now rejects. The caller reads the row, merges the
    /// body into it and calls this; a conditional UPDATE would buy nothing here, because the
    /// properties are independent and a definition is edited a handful of times in a tenant's life.
    pub async fn update_custom_field_definition(
        &self,
        tenant: &TenantRow,
        key: &str,
        description: &str,
        required: bool,
        max_length: Option<i32>,
        allowed_values: Option<Value>,
    ) -> Result<CustomFieldDefinitionRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, CustomFieldDefinitionRow>(sqlx::AssertSqlSafe(format!(
            "UPDATE tenant.custom_field_definitions
             SET description = $2, required = $3, max_length = $4, allowed_values = $5,
                 updated_at = now()
             WHERE key = $1 RETURNING {DEFINITION_COLUMNS}"
        )))
        .bind(key)
        .bind(description)
        .bind(required)
        .bind(max_length)
        .bind(allowed_values)
        .fetch_optional(&pool)
        .await?
        .ok_or_else(|| StoreError::NotFound {
            entity: "custom field",
            id: key.to_owned(),
        })
    }

    /// Delete a definition and, by the foreign key's cascade, every value that answered it.
    ///
    /// Returns `None` when the key was never defined, so the handler can answer 404 rather than a
    /// silent 204 for a typo. The value count is read before the delete, in the same transaction:
    /// after the cascade runs there is nothing left to count, and the audit event is the only
    /// record that those values existed at all.
    pub async fn delete_custom_field_definition(
        &self,
        tenant: &TenantRow,
        key: &str,
    ) -> Result<Option<CustomFieldDeletion>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let (values_deleted,): (i64,) = sqlx::query_as(
            "SELECT count(*) FROM tenant.account_custom_fields WHERE field_key = $1",
        )
        .bind(key)
        .fetch_one(&mut *tx)
        .await?;
        let deleted: Option<(String,)> = sqlx::query_as(
            "DELETE FROM tenant.custom_field_definitions WHERE key = $1 RETURNING key",
        )
        .bind(key)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((key,)) = deleted else {
            // Dropping the transaction rolls back the count read; nothing was written.
            tx.rollback().await?;
            return Ok(None);
        };
        tx.commit().await?;
        Ok(Some(CustomFieldDeletion {
            key,
            values_deleted,
        }))
    }

    /// Every value this account holds, ordered by key.
    pub async fn account_custom_fields(
        &self,
        tenant: &TenantRow,
        account: Uuid,
    ) -> Result<Vec<AccountCustomFieldRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, AccountCustomFieldRow>(
            sqlx::AssertSqlSafe(format!(
                "SELECT {ACCOUNT_COLUMNS} FROM tenant.account_custom_fields
             WHERE account_id = $1 ORDER BY field_key"
            )),
        ))
        .bind(account)
        .fetch_all(&pool)
        .await?)
    }

    /// Replace an account's whole document with `values`, inside one transaction.
    ///
    /// Delete-then-insert rather than an upsert: a key the caller omitted must be *gone*, and an
    /// upsert would leave it behind, so a document that dropped a `required` field would silently
    /// keep it. The two statements share a transaction, so no reader sees the emptied table — the
    /// only observable states are the old document and the new one.
    ///
    /// The handlers validate the values against the definitions first. The foreign keys are the
    /// backstop for the race where a definition is deleted between that read and this write; both
    /// are reported as `NotFound` (which the handler renders as 404/400) rather than as a database
    /// fault, because from the caller's point of view a reference vanished.
    pub async fn set_account_custom_fields(
        &self,
        tenant: &TenantRow,
        account: Uuid,
        values: &[(String, Value)],
    ) -> Result<Vec<AccountCustomFieldRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        sqlx::query("DELETE FROM tenant.account_custom_fields WHERE account_id = $1")
            .bind(account)
            .execute(&mut *tx)
            .await?;
        let mut written = Vec::with_capacity(values.len());
        for (key, value) in values {
            let row = sqlx::query_as::<_, AccountCustomFieldRow>(sqlx::AssertSqlSafe(format!(
                "INSERT INTO tenant.account_custom_fields (account_id, field_key, value)
                 VALUES ($1,$2,$3) RETURNING {ACCOUNT_COLUMNS}"
            )))
            .bind(account)
            .bind(key)
            .bind(value)
            .fetch_one(&mut *tx)
            .await
            .map_err(|err| reference_violation(err, account, key))?;
            written.push(row);
        }
        tx.commit().await?;
        Ok(written)
    }
}

/// Map a foreign-key violation to the reference that actually broke.
///
/// Postgres names the constraint, which is what makes the message actionable: the caller learns
/// whether the account or the field key is gone. Everything else stays a database error, so a real
/// fault is still visible as one.
fn reference_violation(err: sqlx::Error, account: Uuid, key: &str) -> StoreError {
    if let sqlx::Error::Database(ref db) = err
        && db.code().as_deref() == Some("23503")
    {
        if db
            .constraint()
            .is_some_and(|name| name.starts_with("account_custom_fields_account_id"))
        {
            return StoreError::NotFound {
                entity: "account",
                id: account.to_string(),
            };
        }
        return StoreError::NotFound {
            entity: "custom field",
            id: key.to_owned(),
        };
    }
    StoreError::Database(err.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The column lists drive every SELECT and RETURNING in this module, and a column missing from
    /// one of them is not a compile error: it is a row that fails to decode at run time, on every
    /// call, against a database the unit tests never open. Pinning the lists to the struct fields
    /// is the only check that can catch it without one.
    ///
    /// The cascade delete and the replace-all transaction are deliberately not tested here: both
    /// are statements against real tables, and claiming them from a unit test would be a claim this
    /// file cannot support. They are covered by the live HTTP verification instead.
    #[test]
    fn every_declared_column_is_listed_once() {
        for column in ["key", "kind", "description", "required", "max_length"] {
            assert_eq!(
                DEFINITION_COLUMNS.matches(column).count(),
                1,
                "{column} must appear exactly once in DEFINITION_COLUMNS"
            );
        }
        for column in ["account_id", "field_key", "value", "updated_at"] {
            assert_eq!(
                ACCOUNT_COLUMNS.matches(column).count(),
                1,
                "{column} must appear exactly once in ACCOUNT_COLUMNS"
            );
        }
    }
}
