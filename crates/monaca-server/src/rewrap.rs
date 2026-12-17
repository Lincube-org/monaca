//! `monaca-server rewrap` — move sealed values from the retiring KEK to the current one.
//!
//! Rotation is a three-step procedure (§10.7):
//!
//! 1. restart with `MONACA_KEK` = the new key and `MONACA_KEK_PREVIOUS` = the old key; reads try
//!    the new key first and the old one second, while new writes use the new key;
//! 2. run this command, which opens every sealed value with either key and writes it back under
//!    the new one;
//! 3. restart without `MONACA_KEK_PREVIOUS`.
//!
//! Every row is migrated with a compare-and-swap on its current bytes, so a value the server
//! rewrote concurrently is skipped rather than overwritten. A value that opens with the current
//! key is skipped, which is what makes the command safe to run again after an interruption.

use std::sync::Arc;

use anyhow::Context;
use monaca_crypto::{KeyProvider, rewrap};
use monaca_store::{Store, StoreError, TenantRow};
use sqlx::{AssertSqlSafe, PgPool};

use crate::cli::RewrapArgs;

/// One sealed column and the column that identifies its row. An empty `key` means the table has a
/// single row (`singleton`), so the update addresses it directly.
struct SealedColumn {
    table: &'static str,
    key: &'static str,
    column: &'static str,
    /// Rows to touch. `None` means every row; `credentials` also holds argon2 password hashes
    /// and must be limited to the sealed kinds.
    filter: Option<&'static str>,
}

/// Every tenant-scoped column sealed with the tenant DEK.
///
/// Keep this list in step with the migrations: a new `_enc` column that this command does not
/// know about would stay unreadable after the old KEK is removed.
const TENANT_COLUMNS: &[SealedColumn] = &[
    SealedColumn {
        table: "tenant.signing_keys",
        key: "id",
        column: "private_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.credentials",
        key: "id",
        column: "secret_enc",
        filter: Some("kind IN ('totp','passkey')"),
    },
    SealedColumn {
        table: "tenant.backup_codes",
        key: "id",
        column: "code_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.totp_enrollments",
        key: "account_id",
        column: "secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.social_connectors",
        key: "connector_id",
        column: "client_secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.sso_connectors",
        key: "connector_id",
        column: "client_secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.delivery_connector",
        key: "",
        column: "secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.webhooks",
        key: "id",
        column: "secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.sign_in_experience",
        key: "",
        column: "captcha_secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.social_states",
        key: "id",
        column: "code_verifier_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.sso_states",
        key: "id",
        column: "code_verifier_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.saml_sp_keys",
        key: "id",
        column: "private_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.audit_checkpoint_keys",
        key: "id",
        column: "private_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.mcp_servers",
        key: "id",
        column: "static_headers_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.mcp_servers",
        key: "id",
        column: "oauth_client_secret_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.mcp_upstream_tokens",
        key: "id",
        column: "access_token_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.mcp_upstream_tokens",
        key: "id",
        column: "refresh_token_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.mcp_oauth_states",
        key: "id",
        column: "code_verifier_enc",
        filter: None,
    },
    SealedColumn {
        table: "tenant.ldap_connectors",
        key: "id",
        column: "bind_password_sealed",
        filter: None,
    },
    SealedColumn {
        table: "tenant.hooks",
        key: "id",
        column: "secret_enc",
        filter: None,
    },
];

/// The control-plane DSNs, sealed directly with the platform KEK rather than a tenant DEK.
const CLUSTER_COLUMNS: &[(&str, &str)] =
    &[("clusters", "admin_dsn_enc"), ("clusters", "app_dsn_enc")];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrap_covers_every_sealed_runtime_column() {
        let covered = |table: &str, column: &str| {
            TENANT_COLUMNS
                .iter()
                .any(|entry| entry.table == table && entry.column == column)
        };
        for (table, column) in [
            ("tenant.signing_keys", "private_enc"),
            ("tenant.credentials", "secret_enc"),
            ("tenant.backup_codes", "code_enc"),
            ("tenant.totp_enrollments", "secret_enc"),
            ("tenant.social_connectors", "client_secret_enc"),
            ("tenant.sso_connectors", "client_secret_enc"),
            ("tenant.delivery_connector", "secret_enc"),
            ("tenant.webhooks", "secret_enc"),
            ("tenant.sign_in_experience", "captcha_secret_enc"),
            ("tenant.social_states", "code_verifier_enc"),
            ("tenant.sso_states", "code_verifier_enc"),
            ("tenant.saml_sp_keys", "private_enc"),
            ("tenant.audit_checkpoint_keys", "private_enc"),
            ("tenant.mcp_servers", "static_headers_enc"),
            ("tenant.mcp_servers", "oauth_client_secret_enc"),
            ("tenant.mcp_upstream_tokens", "access_token_enc"),
            ("tenant.mcp_upstream_tokens", "refresh_token_enc"),
            ("tenant.mcp_oauth_states", "code_verifier_enc"),
            ("tenant.ldap_connectors", "bind_password_sealed"),
            ("tenant.hooks", "secret_enc"),
            ("tenant.delivery_connector", "secret_enc"),
        ] {
            assert!(
                covered(table, column),
                "missing rewrap entry for {table}.{column}"
            );
        }
    }
}

#[derive(Debug, Default)]
struct Counts {
    migrated: u64,
    skipped: u64,
    failed: u64,
}

const REWRAP_BATCH_SIZE: i64 = 256;

impl Counts {
    fn merge(&mut self, other: Counts) {
        self.migrated += other.migrated;
        self.skipped += other.skipped;
        self.failed += other.failed;
    }
}

/// Run the command.
pub async fn run(args: RewrapArgs) -> anyhow::Result<()> {
    let state = crate::admin_state().await?;
    let deks = Arc::clone(&state.keys);
    let tenants = select_tenants(&state.store, args.tenant.as_deref()).await?;

    let mut total = Counts::default();
    for tenant in &tenants {
        let counts = rewrap_tenant(&state.store, tenant, deks.as_ref(), args.dry_run).await;
        total.merge(counts);
    }

    // The cluster DSNs are only written, never read at runtime, but leaving them under a removed
    // key would make the row unusable later. They are re-wrapped with the platform KEKs.
    let cluster = rewrap_clusters(
        state.store.control(),
        deks.platform_kek(),
        deks.previous_platform_kek(),
        args.dry_run,
    )
    .await;
    total.merge(cluster);

    let verb = if args.dry_run {
        "would re-wrap"
    } else {
        "re-wrapped"
    };
    println!(
        "rewrap: {verb} {} value(s), skipped {}, failed {}",
        total.migrated, total.skipped, total.failed
    );
    if total.failed > 0 {
        anyhow::bail!(
            "{} sealed value(s) could not be opened with the configured KEKs",
            total.failed
        );
    }
    Ok(())
}

async fn select_tenants(store: &Store, slug: Option<&str>) -> anyhow::Result<Vec<TenantRow>> {
    match slug {
        Some(slug) => Ok(vec![
            store
                .tenant_by_slug(slug)
                .await
                .with_context(|| format!("tenant `{slug}`"))?,
        ]),
        None => Ok(store.tenants().await?),
    }
}

async fn rewrap_tenant(
    store: &Store,
    tenant: &TenantRow,
    keys: &dyn KeyProvider,
    dry_run: bool,
) -> Counts {
    let deks = keys.tenant_deks(&tenant.tenant_id());
    if deks.len() < 2 {
        // No previous key is configured: every value either already opens with the current key
        // (skipped) or belongs to neither key (reported). There is nothing to migrate.
        tracing::warn!(
            tenant = %tenant.slug,
            "MONACA_KEK_PREVIOUS is not set; there is no retiring key to re-wrap from"
        );
    }
    let pool = match store.tenant_pool(&tenant.db_name).await {
        Ok(pool) => pool,
        Err(err) => {
            tracing::error!(tenant = %tenant.slug, %err, "could not open the tenant database");
            return Counts {
                failed: 1,
                ..Counts::default()
            };
        }
    };
    let mut counts = Counts::default();
    for column in TENANT_COLUMNS {
        let table = rewrap_column(&pool, column, &deks, dry_run).await;
        match table {
            Ok(table) => counts.merge(table),
            Err(err) => {
                tracing::error!(
                    tenant = %tenant.slug,
                    table = column.table,
                    column = column.column,
                    %err,
                    "could not re-wrap a sealed column"
                );
                counts.failed += 1;
            }
        }
    }
    println!(
        "  tenant {:<24} migrated {:>4}  skipped {:>4}  failed {:>2}",
        tenant.slug, counts.migrated, counts.skipped, counts.failed
    );
    counts
}

async fn rewrap_column(
    pool: &PgPool,
    column: &SealedColumn,
    deks: &[[u8; 32]],
    dry_run: bool,
) -> Result<Counts, StoreError> {
    let mut counts = Counts::default();
    let mut cursor: Option<String> = None;
    loop {
        let mut predicates = Vec::new();
        if let Some(filter) = column.filter {
            predicates.push(filter.to_owned());
        }
        let has_cursor = !column.key.is_empty() && cursor.is_some();
        if has_cursor {
            predicates.push(format!("{key} > $1::uuid", key = column.key));
        }
        let where_clause = if predicates.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", predicates.join(" AND "))
        };
        let key_select = if column.key.is_empty() {
            "NULL::text AS row_key".to_owned()
        } else {
            format!("{key}::text AS row_key", key = column.key)
        };
        let limit_placeholder = if has_cursor { "$2" } else { "$1" };
        let select = format!(
            "SELECT {key_select}, {column} AS sealed FROM {table}{where_clause}
             ORDER BY {order_key} LIMIT {limit_placeholder}",
            column = column.column,
            table = column.table,
            order_key = if column.key.is_empty() {
                "1"
            } else {
                column.key
            },
        );
        let mut query =
            sqlx::query_as::<_, (Option<String>, Option<Vec<u8>>)>(AssertSqlSafe(select));
        if has_cursor {
            query = query.bind(cursor.as_deref());
        }
        let rows = query.bind(REWRAP_BATCH_SIZE).fetch_all(pool).await?;
        if rows.is_empty() {
            break;
        }
        for (row_key, sealed) in &rows {
            let Some(sealed) = sealed else {
                continue;
            };
            match rewrap(deks, sealed) {
                Ok(None) => counts.skipped += 1,
                Ok(Some(rewrapped)) => {
                    if dry_run {
                        counts.migrated += 1;
                        continue;
                    }
                    let affected = if column.key.is_empty() {
                        let update = format!(
                            "UPDATE {table} SET {column} = $1 WHERE {column} = $2",
                            table = column.table,
                            column = column.column
                        );
                        sqlx::query(AssertSqlSafe(update))
                            .bind(&rewrapped)
                            .bind(sealed)
                            .execute(pool)
                            .await?
                            .rows_affected()
                    } else {
                        let update = format!(
                            "UPDATE {table} SET {column} = $1
                             WHERE {key}::text = $2 AND {column} = $3",
                            table = column.table,
                            column = column.column,
                            key = column.key
                        );
                        sqlx::query(AssertSqlSafe(update))
                            .bind(&rewrapped)
                            .bind(row_key.as_deref().unwrap_or_default())
                            .bind(sealed)
                            .execute(pool)
                            .await?
                            .rows_affected()
                    };
                    if affected == 1 {
                        counts.migrated += 1;
                    } else {
                        counts.skipped += 1;
                    }
                }
                Err(err) => {
                    tracing::error!(
                        table = column.table,
                        column = column.column,
                        row = row_key.as_deref().unwrap_or("(singleton)"),
                        %err,
                        "sealed value opens with no configured key"
                    );
                    counts.failed += 1;
                }
            }
        }
        if column.key.is_empty() || rows.len() < REWRAP_BATCH_SIZE as usize {
            break;
        }
        cursor = rows.last().and_then(|(row_key, _)| row_key.clone());
        if cursor.is_none() {
            break;
        }
    }
    Ok(counts)
}

async fn rewrap_clusters(
    control: &PgPool,
    current: &[u8; 32],
    previous: Option<[u8; 32]>,
    dry_run: bool,
) -> Counts {
    let Some(previous) = previous else {
        return Counts::default();
    };
    let deks = [*current, previous];
    let mut counts = Counts::default();
    for (table, column) in CLUSTER_COLUMNS {
        let mut cursor: Option<String> = None;
        loop {
            let (where_clause, limit_placeholder) = match cursor.as_deref() {
                Some(_) => (" WHERE id > $1::uuid", "$2"),
                None => ("", "$1"),
            };
            let select = format!(
                "SELECT id::text AS row_key, {column} AS sealed FROM {table}{where_clause}
                 ORDER BY id LIMIT {limit_placeholder}",
                table = table,
                column = column,
                where_clause = where_clause,
                limit_placeholder = limit_placeholder,
            );
            let mut query = sqlx::query_as::<_, (String, Vec<u8>)>(AssertSqlSafe(select));
            if cursor.is_some() {
                query = query.bind(cursor.as_deref());
            }
            let rows = match query.bind(REWRAP_BATCH_SIZE).fetch_all(control).await {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::error!(table, column, %err, "could not read control-plane DSNs");
                    counts.failed += 1;
                    break;
                }
            };
            if rows.is_empty() {
                break;
            }
            for (row_key, sealed) in &rows {
                match rewrap(&deks, sealed) {
                    Ok(None) => counts.skipped += 1,
                    Ok(Some(rewrapped)) => {
                        if dry_run {
                            counts.migrated += 1;
                            continue;
                        }
                        let update = format!(
                            "UPDATE {table} SET {column} = $1 WHERE id::text = $2 AND {column} = $3",
                            table = table,
                            column = column,
                        );
                        match sqlx::query(AssertSqlSafe(update))
                            .bind(&rewrapped)
                            .bind(row_key)
                            .bind(sealed)
                            .execute(control)
                            .await
                        {
                            Ok(result) if result.rows_affected() == 1 => counts.migrated += 1,
                            Ok(_) => counts.skipped += 1,
                            Err(err) => {
                                tracing::error!(table, column, row = %row_key, %err, "could not update a cluster row");
                                counts.failed += 1;
                            }
                        }
                    }
                    Err(err) => {
                        tracing::error!(table, column, row = %row_key, %err, "cluster DSN opens with no configured key");
                        counts.failed += 1;
                    }
                }
            }
            if rows.len() < REWRAP_BATCH_SIZE as usize {
                break;
            }
            cursor = rows.last().map(|(row_key, _)| row_key.clone());
        }
    }
    counts
}
