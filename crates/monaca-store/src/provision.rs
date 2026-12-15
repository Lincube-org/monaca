//! Tenant and organization provisioning — §5.4 and §5.5.
//!
//! `CREATE DATABASE` cannot run inside a transaction, so tenant provisioning is a resumable state
//! machine whose progress is the `tenants.state` column. Every step tolerates having already run,
//! which is what makes a retry after a crash safe.
//!
//! Organization provisioning is a single transaction: schema, role, grants, the org migration set
//! and the directory row either all exist or none do.

use monaca_types::{OrgId, TenantId};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::repo::unique_conflict;
use crate::{Store, StoreError, q, quote_ident, validate_login_role, validate_schema_name};

/// A tenant as stored in the control plane.
#[derive(Debug, Clone, FromRow)]
pub struct TenantRow {
    /// `tenants.id`.
    pub id: Uuid,
    /// `tenants.slug`, e.g. `demo`.
    pub slug: String,
    /// `tenants.short`, the identifier fragment in `db_name`, schemas and roles.
    pub short: String,
    /// Cluster that owns this tenant database.
    pub cluster_id: Uuid,
    /// `mt_<short>`.
    pub db_name: String,
    /// `<public_base_url>/t/<slug>`.
    pub issuer: String,
    /// `provisioning` | `active` | `suspended`.
    pub state: String,
}

impl TenantRow {
    /// The tenant's typed id.
    pub fn tenant_id(&self) -> TenantId {
        TenantId::from_uuid(self.id)
    }

    /// Whether the tenant is ready to serve.
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }

    /// `Ok` only for `active`; otherwise the state that is refusing the request.
    pub fn serving(&self) -> Result<(), &str> {
        if self.is_active() {
            Ok(())
        } else {
            Err(self.state.as_str())
        }
    }
}

/// A control-plane provisioning job and its retry status.
#[derive(Debug, Clone, FromRow)]
pub struct ProvisionJobRow {
    pub id: Uuid,
    pub tenant_id: Uuid,
    pub cluster_id: Uuid,
    pub kind: String,
    pub status: String,
    pub attempts: i32,
    pub last_error: Option<String>,
    /// Platform-KEK sealed tenant-create parameters, when this is a create request.
    pub request_enc: Option<Vec<u8>>,
}

/// Parameters captured by `tenant create` and consumed by the asynchronous provisioner.
///
/// The value is serialized and sealed before it is stored in `control.provision_jobs`. Keeping the
/// type in the store crate gives the CLI and worker one contract without putting plaintext
/// credentials in the queue.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantProvisionRequest {
    pub admin_email: String,
    pub admin_password: String,
    pub admin_client_id: String,
    pub admin_client_secret: String,
    pub login_client_id: String,
    pub login_redirect_uri: String,
}

/// An organization as stored in its tenant's `tenant.organizations`.
#[derive(Debug, Clone, FromRow)]
pub struct OrgRow {
    /// `organizations.id`.
    pub id: Uuid,
    /// `organizations.slug`, e.g. `acme`.
    pub slug: String,
    /// `org_<oshort>`.
    pub schema_name: String,
    /// `t<tshort>_o<oshort>`.
    pub role_name: String,
    /// `active` | `archived` (§5.6).
    pub state: String,
    /// Whether this is the tenant's default org.
    pub is_default: bool,
    /// Creation time.
    pub created_at: OffsetDateTime,
}

impl OrgRow {
    /// The organization's typed id.
    pub fn org_id(&self) -> OrgId {
        OrgId::from_uuid(self.id)
    }

    /// Whether the org is serving traffic. An archived org keeps its schema and audit chain but
    /// is no longer addressable by slug, so `authorize` and the `/v1` sub-resources refuse it.
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }
}

/// Derive a `short` from a UUIDv7: the **last** symbols of the TypeID suffix.
///
/// Never user input (§5.4). The tail matters: a v7's first symbols encode its timestamp, so two
/// tenants created in the same millisecond would share a prefix and collide on `tenants.short`.
/// The tail is the random part of the UUID, which is what a short id needs. The columns are
/// UNIQUE, so a collision is a loud error rather than a silent merge.
fn short_from_uuid(id: Uuid, len: usize) -> String {
    let suffix = monaca_types::encode_suffix(id);
    suffix[suffix.len() - len..].to_owned()
}

impl Store {
    /// Create a tenant directory row and enqueue its DDL work. This path never opens an admin
    /// connection; a provisioner claims the resulting job and performs DDL separately.
    pub async fn enqueue_tenant_provisioning(
        &self,
        slug: &str,
        public_base_url: &str,
        cluster_id: Uuid,
        request_enc: &[u8],
    ) -> Result<(TenantRow, ProvisionJobRow), StoreError> {
        let id = TenantId::new();
        let short = short_from_uuid(id.uuid(), 8);
        let db_name = format!("mt_{short}");
        let issuer = format!("{}/t/{slug}", public_base_url.trim_end_matches('/'));
        let mut tx = self.control().begin().await?;
        sqlx::query(
            "INSERT INTO tenants (id, slug, short, cluster_id, db_name, issuer, state)
             VALUES ($1,$2,$3,$4,$5,$6,'provisioning') ON CONFLICT (slug) DO NOTHING",
        )
        .bind(id.uuid())
        .bind(slug)
        .bind(&short)
        .bind(cluster_id)
        .bind(&db_name)
        .bind(&issuer)
        .execute(&mut *tx)
        .await?;
        let tenant = sqlx::query_as::<_, TenantRow>(
            "SELECT id, slug, short, cluster_id, db_name, issuer, state FROM tenants WHERE slug = $1 FOR UPDATE",
        )
        .bind(slug)
        .fetch_one(&mut *tx)
        .await?;
        if tenant.state == "active" {
            tx.commit().await?;
            return Err(StoreError::Conflict {
                entity: "tenant provisioning",
                id: slug.to_owned(),
            });
        }
        let job_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO provision_jobs (id, tenant_id, cluster_id, kind, status, request_enc)
             VALUES ($1,$2,$3,'tenant.create','pending',$4)
             ON CONFLICT (tenant_id, kind) WHERE status IN ('pending','running') DO NOTHING",
        )
        .bind(job_id)
        .bind(tenant.id)
        .bind(tenant.cluster_id)
        .bind(request_enc)
        .execute(&mut *tx)
        .await?;
        let job = sqlx::query_as::<_, ProvisionJobRow>(
            "SELECT id, tenant_id, cluster_id, kind, status, attempts, last_error, request_enc
             FROM provision_jobs WHERE tenant_id = $1 AND kind = 'tenant.create'
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(tenant.id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((tenant, job))
    }

    /// Atomically claim one pending or expired lease for any cluster.
    pub async fn claim_provision_job(
        &self,
        worker_id: &str,
    ) -> Result<Option<ProvisionJobRow>, StoreError> {
        self.claim_provision_job_for_cluster(worker_id, None).await
    }

    /// Atomically claim one pending or expired lease for a specific cluster.
    pub async fn claim_provision_job_for_cluster(
        &self,
        worker_id: &str,
        cluster_id: Option<Uuid>,
    ) -> Result<Option<ProvisionJobRow>, StoreError> {
        let mut tx = self.control().begin().await?;
        let row = sqlx::query_as::<_, ProvisionJobRow>(
            "WITH candidate AS (
               SELECT id FROM provision_jobs
               WHERE (status = 'pending' OR (status = 'running' AND locked_at < now() - interval '10 minutes'))
                 AND ($2::uuid IS NULL OR cluster_id = $2)
               ORDER BY created_at FOR UPDATE SKIP LOCKED LIMIT 1
             ) UPDATE provision_jobs j SET status='running', attempts=attempts+1,
                 locked_at=now(), lock_owner=$1, updated_at=now()
               FROM candidate c WHERE j.id=c.id
               RETURNING j.id,j.tenant_id,j.cluster_id,j.kind,j.status,j.attempts,j.last_error,j.request_enc",
        )
        .bind(worker_id)
        .bind(cluster_id)
        .fetch_optional(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(row)
    }

    /// Mark a claimed job done and activate its tenant in the same control transaction.
    pub async fn complete_provision_job(
        &self,
        job_id: Uuid,
        worker_id: &str,
    ) -> Result<(), StoreError> {
        let mut tx = self.control().begin().await?;
        let tenant_id: Option<(Uuid,)> = sqlx::query_as(
            "UPDATE provision_jobs SET status='succeeded', locked_at=NULL, lock_owner=NULL,
               last_error=NULL, updated_at=now()
             WHERE id=$1 AND status='running' AND lock_owner=$2 RETURNING tenant_id",
        )
        .bind(job_id)
        .bind(worker_id)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((tenant_id,)) = tenant_id else {
            return Err(StoreError::Conflict {
                entity: "provision job lease",
                id: job_id.to_string(),
            });
        };
        let activated = sqlx::query("UPDATE tenants SET state='active', updated_at=now() WHERE id=$1 AND state='provisioning'")
            .bind(tenant_id).execute(&mut *tx).await?;
        if activated.rows_affected() != 1 {
            return Err(StoreError::Conflict {
                entity: "tenant provisioning state",
                id: tenant_id.to_string(),
            });
        }
        tx.commit().await?;
        Ok(())
    }

    /// Extend a job lease while a worker is performing a long migration.
    pub async fn renew_provision_job_lease(
        &self,
        job_id: Uuid,
        worker_id: &str,
    ) -> Result<(), StoreError> {
        let result = sqlx::query(
            "UPDATE provision_jobs SET locked_at=now(), updated_at=now()
             WHERE id=$1 AND status='running' AND lock_owner=$2",
        )
        .bind(job_id)
        .bind(worker_id)
        .execute(self.control())
        .await?;
        if result.rows_affected() != 1 {
            return Err(StoreError::Conflict {
                entity: "provision job lease",
                id: job_id.to_string(),
            });
        }
        Ok(())
    }

    /// Return a failed job to the retry queue without changing tenant state.
    pub async fn fail_provision_job(
        &self,
        job_id: Uuid,
        worker_id: &str,
        error: &str,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE provision_jobs SET status='pending', locked_at=NULL, lock_owner=NULL,
               last_error=$3, updated_at=now()
             WHERE id=$1 AND status='running' AND lock_owner=$2",
        )
        .bind(job_id)
        .bind(worker_id)
        .bind(error.chars().take(1000).collect::<String>())
        .execute(self.control())
        .await?;
        Ok(())
    }

    /// Create the tenant database and apply tenant/module migrations without activating it.
    /// Called only by a claimed provisioner job; completion/activation is a separate atomic step.
    pub async fn prepare_tenant_database(&self, tenant: &TenantRow) -> Result<(), StoreError> {
        if let Err(err) = sqlx::query(q(format!(
            "CREATE DATABASE {}",
            quote_ident(&tenant.db_name)
        )))
        .execute(self.admin())
        .await
        {
            match &err {
                sqlx::Error::Database(db) if db.code().as_deref() == Some("42P04") => {}
                _ => return Err(err.into()),
            }
        }
        let pool = self.provisioning_pool(&tenant.db_name).await?;
        crate::apply_tenant(&pool, &tenant.short).await?;
        Ok(())
    }

    /// Provision a tenant — §5.4. Idempotent at every step.
    ///
    /// `slug` is validated by the `tenants` CHECK constraint; `short`, `db_name` and `issuer` are
    /// derived here and never taken from the caller.
    pub async fn provision_tenant(
        &self,
        slug: &str,
        public_base_url: &str,
        cluster_id: Uuid,
    ) -> Result<TenantRow, StoreError> {
        // Step 1: the saga row. Re-read if it already exists.
        let tenant_id = TenantId::new();
        let short = short_from_uuid(tenant_id.uuid(), 8);
        let db_name = format!("mt_{short}");
        let issuer = format!("{}/t/{slug}", public_base_url.trim_end_matches('/'));

        sqlx::query(
            "INSERT INTO tenants (id, slug, short, cluster_id, db_name, issuer, state)
             VALUES ($1,$2,$3,$4,$5,$6,'provisioning')
             ON CONFLICT (slug) DO NOTHING",
        )
        .bind(tenant_id.uuid())
        .bind(slug)
        .bind(&short)
        .bind(cluster_id)
        .bind(&db_name)
        .bind(&issuer)
        .execute(self.control())
        .await?;

        let tenant = self.tenant_by_slug(slug).await?;
        if tenant.is_active() {
            return Ok(tenant);
        }

        // Step 2: the database. `CREATE DATABASE` is not transactional; "already exists" is the
        // idempotent case.
        if let Err(err) = sqlx::query(q(format!(
            "CREATE DATABASE {}",
            quote_ident(&tenant.db_name)
        )))
        .execute(self.admin())
        .await
        {
            match &err {
                sqlx::Error::Database(db) if db.code().as_deref() == Some("42P04") => {}
                _ => return Err(err.into()),
            }
        }

        // Step 3: the tenant migration set (which includes `tenant.organizations`).
        let pool = self.tenant_pool(&tenant.db_name).await?;
        crate::apply_tenant(&pool, &tenant.short).await?;

        // Step 5: active.
        self.activate_tenant(slug).await?;
        self.tenant_by_slug(slug).await
    }

    /// Move a tenant between serving states. `provisioning` is never a target.
    ///
    /// The caller (the `tenant` CLI) validates and prints the transition; this method enforces the
    /// state machine so a direct call cannot put a half-provisioned tenant into service.
    pub async fn set_tenant_state(
        &self,
        slug: &str,
        target: &str,
    ) -> Result<TenantRow, StoreError> {
        let tenant = self.tenant_by_slug(slug).await?;
        let allowed = match (tenant.state.as_str(), target) {
            ("active", "suspended") | ("active", "archived") => true,
            ("suspended", "active") | ("suspended", "archived") => true,
            ("archived", "active") => true,
            (state, target) if state == target => true,
            _ => false,
        };
        if !allowed {
            return Err(StoreError::Database(format!(
                "tenant `{slug}` cannot move from `{}` to `{target}`",
                tenant.state
            )));
        }
        sqlx::query("UPDATE tenants SET state = $2, updated_at = now() WHERE slug = $1")
            .bind(slug)
            .bind(target)
            .execute(self.control())
            .await?;
        self.tenant_by_slug(slug).await
    }

    /// Create or update the least-privilege login and grant it the request-path surface.
    ///
    /// `bootstrap` calls this for every tenant after the org roles exist. The login is `LOGIN
    /// NOINHERIT`; its org-role memberships therefore only take effect inside the request path's
    /// `SET LOCAL ROLE`. `PUBLIC` loses `CONNECT` on each tenant database, so a role that was not
    /// provisioned cannot open one even if it guesses the name.
    pub async fn provision_app_role(&self, user: &str, password: &str) -> Result<(), StoreError> {
        validate_login_role(user)?;
        if password.is_empty() {
            return Err(StoreError::TenantPoolRole(
                "MONACA_APP_DB_PASSWORD is empty".to_owned(),
            ));
        }
        let role = quote_ident(user);
        let password = password.replace('\'', "''");
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(user)
                .fetch_one(self.admin())
                .await?;
        let statement = if exists {
            format!("ALTER ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        } else {
            format!("CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        };
        sqlx::query(q(statement)).execute(self.admin()).await?;

        let control_database: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(self.control())
            .await?;
        for statement in [
            format!(
                "GRANT CONNECT ON DATABASE {} TO {role}",
                quote_ident(&control_database)
            ),
            format!("GRANT USAGE ON SCHEMA public TO {role}"),
            // The delivery worker and request-path tenant-pool resolver need only the tenant
            // directory and the encrypted app DSN. Keep the platform and admin DSNs out of this
            // role's view while allowing a worker configured with the app DSN to enumerate its
            // delivery work and open the cluster's app database.
            format!(
                "GRANT SELECT (id, slug, short, cluster_id, db_name, issuer, state) \
                 ON public.tenants TO {role}"
            ),
            format!("GRANT SELECT (id, app_dsn_enc) ON public.clusters TO {role}"),
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.auth_ip_rate_buckets TO {role}"
            ),
        ] {
            sqlx::query(q(statement)).execute(self.control()).await?;
        }

        for tenant in self.tenants().await? {
            let database = quote_ident(&tenant.db_name);
            sqlx::query(q(format!(
                "REVOKE CONNECT ON DATABASE {database} FROM PUBLIC"
            )))
            .execute(self.admin())
            .await?;
            sqlx::query(q(format!("GRANT CONNECT ON DATABASE {database} TO {role}")))
                .execute(self.admin())
                .await?;

            let pool = self.tenant_pool(&tenant.db_name).await?;
            for statement in [
                format!("GRANT USAGE ON SCHEMA tenant TO {role}"),
                format!(
                    "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant TO {role}"
                ),
                format!(
                    "REVOKE ALL PRIVILEGES ON tenant._migrations, tenant.module_migrations FROM {role}"
                ),
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA tenant \
                     GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}"
                ),
                // A `bigserial` primary key is backed by a sequence, and table DML rights do not
                // imply the right to call `nextval` on it. Without this, an INSERT into a table with
                // a serial key fails as `permission denied for sequence …` — which is how the
                // revocation log (R6-04) first broke `POST /oauth2/revoke` with a 500.
                format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO {role}"),
                format!(
                    "ALTER DEFAULT PRIVILEGES IN SCHEMA tenant \
                     GRANT USAGE, SELECT ON SEQUENCES TO {role}"
                ),
            ] {
                sqlx::query(q(statement)).execute(&pool).await?;
            }

            let org_roles: Vec<(String,)> = sqlx::query_as(
                "SELECT rolname FROM pg_roles WHERE rolname ~ '^t[0-9a-z]+_o[0-9a-z]+$'",
            )
            .fetch_all(&pool)
            .await?;
            for (org_role,) in org_roles {
                let org_role = quote_ident(&org_role);
                sqlx::query(q(format!("GRANT {org_role} TO {role}")))
                    .execute(&pool)
                    .await?;
            }
        }
        Ok(())
    }

    /// Create the app login and grants for one tenant database on this Store's admin cluster.
    pub async fn provision_app_role_for_tenant(
        &self,
        tenant: &TenantRow,
        user: &str,
        password: &str,
    ) -> Result<(), StoreError> {
        validate_login_role(user)?;
        if password.is_empty() {
            return Err(StoreError::TenantPoolRole(
                "MONACA_APP_DB_PASSWORD is empty".to_owned(),
            ));
        }
        let role = quote_ident(user);
        let password = password.replace('\'', "''");
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname=$1)")
                .bind(user)
                .fetch_one(self.admin())
                .await?;
        let ddl = if exists {
            format!("ALTER ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        } else {
            format!("CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        };
        sqlx::query(q(ddl)).execute(self.admin()).await?;
        let database = quote_ident(&tenant.db_name);
        sqlx::query(q(format!(
            "REVOKE CONNECT ON DATABASE {database} FROM PUBLIC"
        )))
        .execute(self.admin())
        .await?;
        sqlx::query(q(format!("GRANT CONNECT ON DATABASE {database} TO {role}")))
            .execute(self.admin())
            .await?;
        let pool = self.provisioning_pool(&tenant.db_name).await?;
        for statement in [
            format!("GRANT USAGE ON SCHEMA tenant TO {role}"),
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA tenant TO {role}"
            ),
            format!(
                "REVOKE ALL PRIVILEGES ON tenant._migrations, tenant.module_migrations FROM {role}"
            ),
            format!(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA tenant GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {role}"
            ),
            format!("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA tenant TO {role}"),
            format!(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA tenant GRANT USAGE, SELECT ON SEQUENCES TO {role}"
            ),
        ] {
            sqlx::query(q(statement)).execute(&pool).await?;
        }
        let org_roles: Vec<(String,)> = sqlx::query_as(
            "SELECT rolname FROM pg_roles WHERE rolname ~ '^t[0-9a-z]+_o[0-9a-z]+$'",
        )
        .fetch_all(&pool)
        .await?;
        for (org_role,) in org_roles {
            sqlx::query(q(format!("GRANT {} TO {role}", quote_ident(&org_role))))
                .execute(&pool)
                .await?;
        }
        Ok(())
    }

    /// Provision the gateway login used only for shared BFF sessions and login tickets.
    ///
    /// The gateway needs cross-instance session storage, but it does not need access to identity
    /// tables. This role is `NOINHERIT`, has no schema creation rights, and receives DML only on
    /// the two gateway-owned control tables.
    pub async fn provision_gateway_role(
        &self,
        user: &str,
        password: &str,
    ) -> Result<(), StoreError> {
        validate_login_role(user)?;
        if password.is_empty() {
            return Err(StoreError::RolePassword(
                "MONACA_GATEWAY_DB_PASSWORD is empty".to_owned(),
            ));
        }
        let role = quote_ident(user);
        let password = password.replace('\'', "''");
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(user)
                .fetch_one(self.admin())
                .await?;
        let statement = if exists {
            format!("ALTER ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        } else {
            format!("CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        };
        sqlx::query(q(statement)).execute(self.admin()).await?;

        let control: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(self.control())
            .await?;
        for statement in [
            format!(
                "GRANT CONNECT ON DATABASE {} TO {role}",
                quote_ident(&control)
            ),
            format!("GRANT USAGE ON SCHEMA public TO {role}"),
            format!(
                "REVOKE ALL ON TABLE public.gateway_sessions, public.gateway_login_tickets FROM {role}"
            ),
            format!(
                "GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE \
                 public.gateway_sessions, public.gateway_login_tickets TO {role}"
            ),
        ] {
            sqlx::query(q(statement)).execute(self.control()).await?;
        }
        Ok(())
    }

    /// Provision the least-privilege login the Bun module data plane uses.
    ///
    /// The role may read the tenant directory (`public.tenants` and `tenant.organizations`) and
    /// read/write `mod_*` tables and claim/expire gateway replay nonces through fixed functions. It may not touch
    /// core identity tables or BFF sessions and has no `CREATE` privilege:
    /// module DDL runs through `migrate`, never through the gateway.
    pub async fn provision_module_role(
        &self,
        user: &str,
        password: &str,
    ) -> Result<(), StoreError> {
        validate_login_role(user)?;
        if password.is_empty() {
            return Err(StoreError::RolePassword(
                "MONACA_MODULE_DB_PASSWORD is empty".to_owned(),
            ));
        }
        let role = quote_ident(user);
        let password = password.replace('\'', "''");
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(user)
                .fetch_one(self.admin())
                .await?;
        let statement = if exists {
            format!("ALTER ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        } else {
            format!("CREATE ROLE {role} LOGIN NOINHERIT PASSWORD '{password}'")
        };
        sqlx::query(q(statement)).execute(self.admin()).await?;

        let control: String = sqlx::query_scalar("SELECT current_database()")
            .fetch_one(self.control())
            .await?;
        for statement in [
            format!(
                "GRANT CONNECT ON DATABASE {} TO {role}",
                quote_ident(&control)
            ),
            format!("GRANT USAGE ON SCHEMA public TO {role}"),
            format!("GRANT SELECT (id, slug, db_name, state) ON public.tenants TO {role}"),
            format!("REVOKE ALL ON public.gateway_module_capabilities FROM {role}"),
            format!(
                "GRANT EXECUTE ON FUNCTION public.claim_module_capability(text, text, timestamptz) TO {role}"
            ),
            format!("GRANT EXECUTE ON FUNCTION public.expire_module_capabilities() TO {role}"),
        ] {
            sqlx::query(q(statement)).execute(self.control()).await?;
        }

        for tenant in self.tenants().await? {
            sqlx::query(q(format!(
                "GRANT CONNECT ON DATABASE {} TO {role}",
                quote_ident(&tenant.db_name)
            )))
            .execute(self.admin())
            .await?;

            let pool = self.provisioning_pool(&tenant.db_name).await?;
            sqlx::query(q(format!("GRANT USAGE ON SCHEMA tenant TO {role}")))
                .execute(&pool)
                .await?;
            sqlx::query(q(format!(
                "GRANT SELECT (id, slug, schema_name, state) ON tenant.organizations TO {role}"
            )))
            .execute(&pool)
            .await?;

            let mut schemas = vec!["tenant".to_owned()];
            for org in self.all_orgs(&tenant).await? {
                validate_schema_name(&org.schema_name)?;
                schemas.push(org.schema_name);
            }

            for schema_name in schemas {
                sqlx::query(q(format!(
                    "GRANT USAGE ON SCHEMA {} TO {role}",
                    quote_ident(&schema_name)
                )))
                .execute(&pool)
                .await?;

                let tables: Vec<(String,)> = sqlx::query_as(
                    "SELECT tablename FROM pg_tables \
                     WHERE schemaname = $1 AND tablename LIKE 'mod\\_%'",
                )
                .bind(&schema_name)
                .fetch_all(&pool)
                .await?;
                for (table,) in tables {
                    sqlx::query(q(format!(
                        "GRANT SELECT, INSERT, UPDATE, DELETE ON {}.{} TO {role}",
                        quote_ident(&schema_name),
                        quote_ident(&table)
                    )))
                    .execute(&pool)
                    .await?;
                }

                let sequences: Vec<(String,)> = sqlx::query_as(
                    "SELECT sequencename FROM pg_sequences \
                     WHERE schemaname = $1 AND sequencename LIKE 'mod\\_%'",
                )
                .bind(&schema_name)
                .fetch_all(&pool)
                .await?;
                for (sequence,) in sequences {
                    sqlx::query(q(format!(
                        "GRANT USAGE, SELECT ON SEQUENCE {}.{} TO {role}",
                        quote_ident(&schema_name),
                        quote_ident(&sequence)
                    )))
                    .execute(&pool)
                    .await?;
                }
            }
        }
        Ok(())
    }

    /// Re-apply the tenant-schema grants every org role needs, for orgs provisioned before a grant
    /// was added.
    ///
    /// `provision_org` grants a fixed, enumerated list of tenant-schema tables to the org role. When
    /// a later migration adds a tenant-schema table that an org transaction must write, an existing
    /// deployment keeps the old grant list — and the first write fails at runtime with
    /// `permission denied for table …`, which is exactly how the revocation log (R6-04) broke
    /// `DELETE /v1/orgs/{org}/grants/{id}` on an upgraded database while a fresh one worked.
    ///
    /// Called from `migrate` after the migrations, so bringing a deployment up to date is one
    /// command. Rebuild the tenant-schema grant list on every role so older broad grants are
    /// removed as well as new ones added.
    pub async fn regrant_org_roles(&self, tenant: &TenantRow) -> Result<usize, StoreError> {
        let orgs = self.all_orgs(tenant).await?;
        let pool = self.provisioning_pool(&tenant.db_name).await?;
        let mut granted = 0usize;
        for org in &orgs {
            let role = quote_ident(&org.role_name);

            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)",
            )
            .bind(&org.role_name)
            .fetch_one(&pool)
            .await?;
            if !exists {
                return Err(StoreError::Database(format!(
                    "organization role `{}` is missing",
                    org.role_name
                )));
            }

            for statement in [
                format!("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA tenant FROM {role}"),
                format!("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA tenant FROM {role}"),
                format!("GRANT USAGE ON SCHEMA tenant TO {role}"),
                format!("GRANT SELECT (id, primary_email) ON tenant.accounts TO {role}"),
                format!("GRANT SELECT ON tenant.organizations TO {role}"),
                format!(
                    "GRANT SELECT, INSERT, DELETE ON tenant.agent_directory TO {role}"
                ),
                format!("GRANT SELECT, INSERT ON tenant.revocation_log TO {role}"),
                format!(
                    "GRANT USAGE, SELECT ON SEQUENCE tenant.revocation_log_seq_seq TO {role}"
                ),
            ] {
                sqlx::query(q(statement)).execute(&pool).await?;
                granted += 1;
            }
        }
        Ok(granted)
    }

    /// Provision an organization in one transaction — §5.5.
    ///
    /// `org_id` is generated by the caller **before** the transaction, so a retried request
    /// derives the same schema and role names and the whole transaction is a no-op.
    pub async fn provision_org(
        &self,
        tenant: &TenantRow,
        slug: &str,
        org_id: OrgId,
        is_default: bool,
    ) -> Result<OrgRow, StoreError> {
        let oshort = short_from_uuid(org_id.uuid(), 8);
        let schema_name = format!("org_{oshort}");
        let role_name = format!("t{}_o{oshort}", tenant.short);
        let app_user = std::env::var("MONACA_APP_DB_USER").unwrap_or_else(|_| "monaca_app".into());

        // The tenant DDL below needs the provisioning login; the app login cannot create schemas,
        // roles or tables. Every non-provisioning tenant query still runs through the app pool.
        let pool = self.provisioning_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;

        sqlx::query(q(format!(
            "CREATE SCHEMA IF NOT EXISTS {}",
            quote_ident(&schema_name)
        )))
        .execute(&mut *tx)
        .await?;

        // A role is cluster-wide; it may already exist after a crashed attempt. Checking first
        // matters: a failed statement would abort this transaction and every later grant with it.
        let role_exists: bool =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = $1)")
                .bind(&role_name)
                .fetch_one(&mut *tx)
                .await?;
        if !role_exists {
            sqlx::query(q(format!(
                "CREATE ROLE {} NOLOGIN",
                quote_ident(&role_name)
            )))
            .execute(&mut *tx)
            .await?;
        }

        for statement in [
            format!(
                "GRANT USAGE ON SCHEMA {} TO {}",
                quote_ident(&schema_name),
                quote_ident(&role_name)
            ),
            format!(
                "GRANT USAGE ON SCHEMA tenant TO {}",
                quote_ident(&role_name)
            ),
            format!(
                "REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA tenant FROM {}",
                quote_ident(&role_name)
            ),
            format!(
                "REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA tenant FROM {}",
                quote_ident(&role_name)
            ),
            format!(
                "GRANT SELECT (id, primary_email) ON tenant.accounts TO {}",
                quote_ident(&role_name)
            ),
            format!(
                "GRANT SELECT ON tenant.organizations TO {}",
                quote_ident(&role_name)
            ),
            format!(
                "GRANT SELECT, INSERT, DELETE ON tenant.agent_directory TO {}",
                quote_ident(&role_name)
            ),
            // The revocation log is written by `revoke_grant`, which runs inside an **org**
            // transaction — `grants` lives in the org schema, so that is where the revoke happens.
            // Publishing the revocation from elsewhere would mean the write and its publication
            // are no longer one transaction, which is the property the whole design leans on.
            //
            // The sequence grant is separate because a `bigserial` INSERT needs `nextval`, and
            // table rights do not imply sequence rights: omitting it surfaces as
            // `permission denied for sequence revocation_log_seq_seq`.
            format!(
                "GRANT SELECT, INSERT ON tenant.revocation_log TO {}",
                quote_ident(&role_name)
            ),
            format!(
                "GRANT USAGE, SELECT ON SEQUENCE tenant.revocation_log_seq_seq TO {}",
                quote_ident(&role_name)
            ),
            format!(
                "ALTER DEFAULT PRIVILEGES IN SCHEMA {} GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO {}",
                quote_ident(&schema_name),
                quote_ident(&role_name)
            ),
        ] {
            sqlx::query(q(statement)).execute(&mut *tx).await?;
        }

        // Step 4: the org migration set.
        crate::migrate::apply_org(&mut tx, &schema_name, &tenant.short, &oshort).await?;

        // After the tables exist, grant on all of them as well: `ALTER DEFAULT PRIVILEGES` covers
        // tables created after this point, not the ones just created.
        sqlx::query(q(format!(
            "GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA {} TO {}",
            quote_ident(&schema_name),
            quote_ident(&role_name)
        )))
        .execute(&mut *tx)
        .await?;

        // Membership only. `monaca_app` is created NOINHERIT (§5.1), so this confers nothing until
        // `SET LOCAL ROLE` runs. Both grants are best-effort: a deployment may not have created
        // the app role yet, and a failed GRANT must not abort the provisioning transaction.
        let connect_user = current_user(&mut *tx).await?;
        for grantee in [app_user.as_str(), connect_user.as_str()] {
            let _ = try_exec(
                &mut *tx,
                format!(
                    "GRANT {} TO {}",
                    quote_ident(&role_name),
                    quote_ident(grantee)
                ),
            )
            .await;
        }

        sqlx::query(
            "INSERT INTO tenant.organizations (id, slug, schema_name, role_name, state, is_default)
             VALUES ($1,$2,$3,$4,'active',$5)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(org_id.uuid())
        .bind(slug)
        .bind(&schema_name)
        .bind(&role_name)
        .bind(is_default)
        .execute(&mut *tx)
        .await
        // A duplicate slug fails here, after the schema and role DDL: PostgreSQL aborts the
        // transaction, so the rollback removes both and the caller sees "already taken" — the
        // unique index in `tenant.organizations` is the authority, not a prior SELECT.
        .map_err(|err| unique_conflict(err, "organization"))?;

        tx.commit().await?;

        self.org_by_id(tenant, org_id).await
    }
}

/// The role the provisioning connection is running as.
async fn current_user(conn: &mut sqlx::PgConnection) -> Result<String, StoreError> {
    let (user,): (String,) = sqlx::query_as("SELECT current_user")
        .fetch_one(&mut *conn)
        .await?;
    Ok(user)
}

/// Run a statement that is allowed to fail without aborting the surrounding transaction.
///
/// PostgreSQL marks a transaction aborted on any error, so "best effort" needs a savepoint rather
/// than an ignored `Result`. This is how the two membership grants stay optional.
async fn try_exec(conn: &mut sqlx::PgConnection, sql: String) -> Result<(), StoreError> {
    sqlx::query("SAVEPOINT monaca_best_effort")
        .execute(&mut *conn)
        .await?;
    match sqlx::query(q(sql)).execute(&mut *conn).await {
        Ok(_) => {
            sqlx::query("RELEASE SAVEPOINT monaca_best_effort")
                .execute(&mut *conn)
                .await?;
        }
        Err(_) => {
            sqlx::query("ROLLBACK TO SAVEPOINT monaca_best_effort")
                .execute(&mut *conn)
                .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_is_derived_from_the_uuid_and_honours_the_target_length() {
        let short = short_from_uuid(Uuid::now_v7(), 8);
        assert_eq!(short.len(), 8);
        assert!(
            short
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit()),
            "got {short}"
        );
        assert!(!short.contains('i') && !short.contains('l') && !short.contains('u'));
    }

    #[test]
    fn the_role_name_matches_the_contract_pattern() {
        let tenant_short = "abcd1234";
        let oshort = "efgh5678";
        let role = format!("t{tenant_short}_o{oshort}");
        assert!(crate::validate_role_name(&role).is_ok());
    }

    #[test]
    fn the_schema_name_matches_the_contract_pattern() {
        let oshort = "efgh5678";
        let schema = format!("org_{oshort}");
        assert!(crate::validate_schema_name(&schema).is_ok());
    }
}
