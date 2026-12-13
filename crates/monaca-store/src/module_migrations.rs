//! Module-owned migrations from `spec/modules.json`.
//!
//! The TypeScript module declares its SQL; `bun run modules:manifest` emits it into the committed
//! manifest; this module applies it. Rust remains the only DDL executor: the gateway never
//! receives an admin DSN and the module role has no `CREATE` privilege.
//!
//! Each target schema keeps its own `module_migrations` ledger, keyed by `(module, version)`, so a
//! tenant database and every org schema can say independently what has run. Checksums are
//! compared on replay exactly like the core `_migrations` ledger.

use std::sync::LazyLock;

use serde::Deserialize;
use sqlx::PgConnection;

use crate::{StoreError, q};

/// Where a module migration runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModuleScope {
    /// Every org schema.
    Org,
    /// The tenant schema.
    Tenant,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    modules: Vec<ModuleSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModuleSpec {
    name: String,
    table_prefix: String,
    migrations: Vec<MigrationSpec>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct MigrationSpec {
    version: i64,
    description: String,
    scope: ModuleScope,
    sql: String,
}

/// What one module-migration run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModuleMigrationReport {
    /// `(module, version)` pairs applied by this run, in manifest order.
    pub applied: Vec<(String, i64)>,
    /// Migrations already recorded with the same checksum.
    pub skipped: usize,
}

static MANIFEST: LazyLock<Result<Manifest, String>> = LazyLock::new(|| {
    let manifest: Manifest = serde_json::from_str(include_str!("../../../spec/modules.json"))
        .map_err(|err| err.to_string())?;
    validate(&manifest)?;
    Ok(manifest)
});

fn valid_module_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 40 {
        return false;
    }
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    first.is_ascii_lowercase()
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn validate(manifest: &Manifest) -> Result<(), String> {
    let mut names = std::collections::HashSet::new();
    for module in &manifest.modules {
        if !valid_module_name(&module.name) {
            return Err(format!("invalid module name `{}`", module.name));
        }
        if !names.insert(module.name.as_str()) {
            return Err(format!("module `{}` is listed twice", module.name));
        }
        let expected = format!("mod_{}_", module.name.replace('-', "_"));
        if module.table_prefix != expected {
            return Err(format!(
                "module `{}` table_prefix must be `{expected}`",
                module.name
            ));
        }
        let mut previous = 0i64;
        for migration in &module.migrations {
            if migration.version <= previous {
                return Err(format!(
                    "module `{}` migration versions must strictly increase",
                    module.name
                ));
            }
            if migration.description.trim().is_empty() || migration.sql.trim().is_empty() {
                return Err(format!(
                    "module `{}` migration {} needs a description and SQL",
                    module.name, migration.version
                ));
            }
            previous = migration.version;
        }
    }
    Ok(())
}

/// Apply the manifest's migrations for `scope` inside the caller's transaction. The caller has
/// already set `search_path` to the target schema.
pub async fn apply_module_migrations(
    tx: &mut PgConnection,
    scope: ModuleScope,
) -> Result<ModuleMigrationReport, StoreError> {
    let manifest = match &*MANIFEST {
        Ok(manifest) => manifest,
        Err(error) => return Err(StoreError::ModuleManifest(error.clone())),
    };

    sqlx::query(q("CREATE TABLE IF NOT EXISTS module_migrations (
            module      text NOT NULL,
            version     bigint NOT NULL,
            description text NOT NULL,
            checksum    text NOT NULL,
            applied_at  timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (module, version)
        )"
    .to_owned()))
    .execute(&mut *tx)
    .await?;

    let mut report = ModuleMigrationReport::default();
    for module in &manifest.modules {
        for migration in &module.migrations {
            if migration.scope != scope {
                continue;
            }
            let checksum = crate::migrate::checksum(&migration.sql);
            let recorded: Option<(String,)> = sqlx::query_as(
                "SELECT checksum FROM module_migrations WHERE module = $1 AND version = $2",
            )
            .bind(&module.name)
            .bind(migration.version)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some((recorded,)) = recorded {
                if recorded != checksum {
                    return Err(StoreError::ModuleMigrationChecksum {
                        module: module.name.clone(),
                        version: migration.version,
                        recorded,
                        computed: checksum,
                    });
                }
                report.skipped += 1;
                continue;
            }

            sqlx::raw_sql(q(migration.sql.clone()))
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "INSERT INTO module_migrations (module, version, description, checksum)
                 VALUES ($1,$2,$3,$4)",
            )
            .bind(&module.name)
            .bind(migration.version)
            .bind(&migration.description)
            .bind(&checksum)
            .execute(&mut *tx)
            .await?;
            report
                .applied
                .push((module.name.clone(), migration.version));
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_committed_manifest_parses_and_validates() {
        assert!(MANIFEST.is_ok(), "{:?}", &*MANIFEST);
    }

    #[test]
    fn a_tampered_table_prefix_is_rejected() {
        let manifest = Manifest {
            modules: vec![ModuleSpec {
                name: "mcp-demo".into(),
                table_prefix: "mod_other_".into(),
                migrations: Vec::new(),
            }],
        };
        assert!(validate(&manifest).is_err());
    }

    #[test]
    fn duplicate_modules_are_rejected() {
        let module = ModuleSpec {
            name: "notes".into(),
            table_prefix: "mod_notes_".into(),
            migrations: Vec::new(),
        };
        let manifest = Manifest {
            modules: vec![module.clone(), module],
        };
        assert!(validate(&manifest).is_err());
    }

    #[test]
    fn scope_names_are_lowercase() {
        assert_eq!(
            serde_json::from_str::<ModuleScope>("\"org\"").unwrap(),
            ModuleScope::Org
        );
        assert_eq!(
            serde_json::from_str::<ModuleScope>("\"tenant\"").unwrap(),
            ModuleScope::Tenant
        );
        assert!(serde_json::from_str::<ModuleScope>("\"global\"").is_err());
    }
}
