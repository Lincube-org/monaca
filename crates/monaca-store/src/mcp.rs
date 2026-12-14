//! The external MCP registry and the Token Vault — R3.
//!
//! Two things live here, and both are tenant-scoped rows:
//!
//! * `mcp_servers` — what an agent may reach (`name`, `url`, transport, how to authenticate
//!   upstream, which scopes a tool demands, and whether a verified identity is minted for it).
//! * `mcp_upstream_tokens` / `mcp_oauth_states` — the per-account (and per-agent) credential the
//!   proxy presents upstream, plus the short-lived state a browser-borne OAuth connect needs.
//!
//! Secrets are sealed by the caller: this module stores bytes and never holds a key provider, the
//! same rule `credentials.secret_enc` follows.

use monaca_types::AccountId;
use serde_json::Value;
use sqlx::FromRow;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::provision::TenantRow;
use crate::repo::unique_conflict;
use crate::{Store, StoreError};

/// One registered MCP server.
#[derive(Debug, Clone, FromRow)]
pub struct McpServerRow {
    /// Row id; the API addresses `name`, not this.
    pub id: Uuid,
    /// The slug in `/t/{tenant}/mcp/{name}`; unique per tenant.
    pub name: String,
    /// Human-readable label.
    pub display_name: String,
    /// The upstream base URL.
    pub url: String,
    /// `streamable_http` today.
    pub transport: String,
    /// Whether the proxy may use it at all.
    pub enabled: bool,
    /// `none` | `static_header` | `oauth`.
    pub upstream_auth: String,
    /// Sealed JSON object of headers to add upstream.
    pub static_headers_enc: Option<Vec<u8>>,
    /// The provider's authorization endpoint, for `oauth`.
    pub oauth_authorization_endpoint: Option<String>,
    /// The provider's token endpoint, for `oauth`.
    pub oauth_token_endpoint: Option<String>,
    /// The client id registered with the provider.
    pub oauth_client_id: Option<String>,
    /// The sealed client secret registered with the provider.
    pub oauth_client_secret_enc: Option<Vec<u8>>,
    /// Scopes requested at connect time.
    pub oauth_scopes: Vec<String>,
    /// `none` | `jwt` — whether the proxy mints `X-Monaca-Identity`.
    pub identity_mode: String,
    /// The tool → scopes map: what an access token must carry to call each named tool.
    pub tool_scopes: Value,
    /// Creation time.
    pub created_at: OffsetDateTime,
    /// Last write time.
    pub updated_at: OffsetDateTime,
}

/// A server as a create supplies it. Secrets are already sealed.
#[derive(Debug, Clone)]
pub struct NewMcpServer {
    /// The slug in the proxy path.
    pub name: String,
    /// Human-readable label.
    pub display_name: String,
    /// Upstream base URL.
    pub url: String,
    /// `streamable_http`.
    pub transport: String,
    /// Whether the proxy may use it.
    pub enabled: bool,
    /// `none` | `static_header` | `oauth`.
    pub upstream_auth: String,
    /// Sealed JSON headers.
    pub static_headers_enc: Option<Vec<u8>>,
    /// Authorization endpoint.
    pub oauth_authorization_endpoint: Option<String>,
    /// Token endpoint.
    pub oauth_token_endpoint: Option<String>,
    /// Client id.
    pub oauth_client_id: Option<String>,
    /// Sealed client secret.
    pub oauth_client_secret_enc: Option<Vec<u8>>,
    /// Scopes requested at connect time.
    pub oauth_scopes: Vec<String>,
    /// `none` | `jwt`.
    pub identity_mode: String,
    /// Tool → required scopes.
    pub tool_scopes: Value,
}

/// One stored upstream credential.
#[derive(Debug, Clone, FromRow)]
pub struct McpUpstreamTokenRow {
    /// Row id.
    pub id: Uuid,
    /// The server it belongs to.
    pub server_id: Uuid,
    /// The account that connected.
    pub account_id: Uuid,
    /// The agent that connected, when the flow carried one.
    pub agent_id: Option<Uuid>,
    /// Sealed access token.
    pub access_token_enc: Vec<u8>,
    /// Sealed refresh token, when the provider issued one.
    pub refresh_token_enc: Option<Vec<u8>>,
    /// When the access token stops being usable.
    pub expires_at: Option<OffsetDateTime>,
    /// The scopes the provider granted.
    pub scopes: Vec<String>,
}

/// The secret half of an upstream token write.
#[derive(Debug, Clone)]
pub struct McpUpstreamTokenWrite {
    /// Sealed access token.
    pub access_token_enc: Vec<u8>,
    /// Sealed refresh token; `None` keeps the stored one on update.
    pub refresh_token_enc: Option<Vec<u8>>,
    /// Expiry, when the provider published one.
    pub expires_at: Option<OffsetDateTime>,
    /// Granted scopes.
    pub scopes: Vec<String>,
}

/// One pending OAuth connect.
#[derive(Debug, Clone, FromRow)]
pub struct McpOauthStateRow {
    /// Sealed PKCE verifier.
    pub code_verifier_enc: Vec<u8>,
    /// The account the connect belongs to.
    pub account_id: Uuid,
}

const SERVER_COLUMNS: &str = "id, name, display_name, url, transport, enabled, upstream_auth, \
     static_headers_enc, oauth_authorization_endpoint, oauth_token_endpoint, oauth_client_id, \
     oauth_client_secret_enc, oauth_scopes, identity_mode, tool_scopes, created_at, updated_at";

impl Store {
    /// Every registered server, by name.
    pub async fn mcp_servers(&self, tenant: &TenantRow) -> Result<Vec<McpServerRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(
            sqlx::query_as::<_, McpServerRow>(sqlx::AssertSqlSafe(format!(
                "SELECT {SERVER_COLUMNS} FROM tenant.mcp_servers ORDER BY name"
            )))
            .fetch_all(&pool)
            .await?,
        )
    }

    /// One server by its slug.
    pub async fn mcp_server_by_name(
        &self,
        tenant: &TenantRow,
        name: &str,
    ) -> Result<Option<McpServerRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(
            sqlx::query_as::<_, McpServerRow>(sqlx::AssertSqlSafe(format!(
                "SELECT {SERVER_COLUMNS} FROM tenant.mcp_servers WHERE name = $1"
            )))
            .bind(name)
            .fetch_optional(&pool)
            .await?,
        )
    }

    /// Register a server. A duplicate slug is `AlreadyExists`.
    pub async fn create_mcp_server(
        &self,
        tenant: &TenantRow,
        new: &NewMcpServer,
    ) -> Result<McpServerRow, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query_as::<_, McpServerRow>(sqlx::AssertSqlSafe(format!(
            "INSERT INTO tenant.mcp_servers
               (id, name, display_name, url, transport, enabled, upstream_auth,
                static_headers_enc, oauth_authorization_endpoint, oauth_token_endpoint,
                oauth_client_id, oauth_client_secret_enc, oauth_scopes, identity_mode, tool_scopes)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)
             RETURNING {SERVER_COLUMNS}"
        )))
        .bind(Uuid::now_v7())
        .bind(&new.name)
        .bind(&new.display_name)
        .bind(&new.url)
        .bind(&new.transport)
        .bind(new.enabled)
        .bind(&new.upstream_auth)
        .bind(new.static_headers_enc.as_deref())
        .bind(new.oauth_authorization_endpoint.as_deref())
        .bind(new.oauth_token_endpoint.as_deref())
        .bind(new.oauth_client_id.as_deref())
        .bind(new.oauth_client_secret_enc.as_deref())
        .bind(&new.oauth_scopes)
        .bind(&new.identity_mode)
        .bind(&new.tool_scopes)
        .fetch_one(&pool)
        .await
        .map_err(|err| unique_conflict(err, "mcp server"))
    }

    /// Replace every editable field of a server. `None` when the slug is unknown.
    pub async fn update_mcp_server(
        &self,
        tenant: &TenantRow,
        name: &str,
        new: &NewMcpServer,
    ) -> Result<Option<McpServerRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let mut tx = pool.begin().await?;
        let existing = sqlx::query_as::<_, McpServerRow>(sqlx::AssertSqlSafe(format!(
            "SELECT {SERVER_COLUMNS} FROM tenant.mcp_servers WHERE name = $1 FOR UPDATE"
        )))
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?;
        let Some(existing) = existing else {
            return Ok(None);
        };

        let upstream_credentials_changed = existing.url != new.url
            || existing.transport != new.transport
            || existing.upstream_auth != new.upstream_auth
            || existing.static_headers_enc != new.static_headers_enc
            || existing.oauth_authorization_endpoint != new.oauth_authorization_endpoint
            || existing.oauth_token_endpoint != new.oauth_token_endpoint
            || existing.oauth_client_id != new.oauth_client_id
            || existing.oauth_client_secret_enc != new.oauth_client_secret_enc
            || existing.oauth_scopes != new.oauth_scopes;
        if upstream_credentials_changed {
            sqlx::query("DELETE FROM tenant.mcp_upstream_tokens WHERE server_id = $1")
                .bind(existing.id)
                .execute(&mut *tx)
                .await?;
            sqlx::query("DELETE FROM tenant.mcp_oauth_states WHERE server_id = $1")
                .bind(existing.id)
                .execute(&mut *tx)
                .await?;
        }

        let updated = sqlx::query_as::<_, McpServerRow>(sqlx::AssertSqlSafe(format!(
            "UPDATE tenant.mcp_servers
             SET display_name = $2, url = $3, transport = $4, enabled = $5, upstream_auth = $6,
                 static_headers_enc = $7, oauth_authorization_endpoint = $8,
                 oauth_token_endpoint = $9, oauth_client_id = $10, oauth_client_secret_enc = $11,
                 oauth_scopes = $12, identity_mode = $13, tool_scopes = $14, updated_at = now()
             WHERE id = $1
             RETURNING {SERVER_COLUMNS}"
        )))
        .bind(existing.id)
        .bind(&new.display_name)
        .bind(&new.url)
        .bind(&new.transport)
        .bind(new.enabled)
        .bind(&new.upstream_auth)
        .bind(new.static_headers_enc.as_deref())
        .bind(new.oauth_authorization_endpoint.as_deref())
        .bind(new.oauth_token_endpoint.as_deref())
        .bind(new.oauth_client_id.as_deref())
        .bind(new.oauth_client_secret_enc.as_deref())
        .bind(&new.oauth_scopes)
        .bind(&new.identity_mode)
        .bind(&new.tool_scopes)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(Some(updated))
    }

    /// Delete a server; its tokens and pending connects cascade. `false` when it did not exist.
    pub async fn delete_mcp_server(
        &self,
        tenant: &TenantRow,
        name: &str,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query("DELETE FROM tenant.mcp_servers WHERE name = $1")
            .bind(name)
            .execute(&pool)
            .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Store (or replace) the upstream credential for one server, account and optional agent.
    pub async fn upsert_mcp_upstream_token(
        &self,
        tenant: &TenantRow,
        server_id: Uuid,
        account_id: AccountId,
        agent_id: Option<Uuid>,
        token: &McpUpstreamTokenWrite,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query(
            "INSERT INTO tenant.mcp_upstream_tokens
               (id, server_id, account_id, agent_id, access_token_enc, refresh_token_enc,
                expires_at, scopes)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
             ON CONFLICT (server_id, account_id,
                          COALESCE(agent_id, '00000000-0000-0000-0000-000000000000'::uuid))
             DO UPDATE SET
               access_token_enc = EXCLUDED.access_token_enc,
               -- A refresh that did not return a new refresh token keeps the old one: providers
               -- that only rotate the access token would otherwise disconnect the account.
               refresh_token_enc = COALESCE(EXCLUDED.refresh_token_enc,
                                            mcp_upstream_tokens.refresh_token_enc),
               expires_at = EXCLUDED.expires_at,
               scopes = EXCLUDED.scopes,
               updated_at = now()",
        )
        .bind(Uuid::now_v7())
        .bind(server_id)
        .bind(account_id.uuid())
        .bind(agent_id)
        .bind(&token.access_token_enc)
        .bind(token.refresh_token_enc.as_deref())
        .bind(token.expires_at)
        .bind(&token.scopes)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// The upstream credential for one server, account and optional agent.
    pub async fn mcp_upstream_token(
        &self,
        tenant: &TenantRow,
        server_id: Uuid,
        account_id: AccountId,
        agent_id: Option<Uuid>,
    ) -> Result<Option<McpUpstreamTokenRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        // `agent_id IS NOT DISTINCT FROM $4` rather than `=`: a human has no agent, and `= NULL`
        // never matches.
        Ok(sqlx::query_as::<_, McpUpstreamTokenRow>(
            "SELECT id, server_id, account_id, agent_id, access_token_enc, refresh_token_enc,
                    expires_at, scopes
             FROM tenant.mcp_upstream_tokens
             WHERE server_id = $1 AND account_id = $2 AND agent_id IS NOT DISTINCT FROM $3",
        )
        .bind(server_id)
        .bind(account_id.uuid())
        .bind(agent_id)
        .fetch_optional(&pool)
        .await?)
    }

    /// Forget one upstream credential. `false` when there was nothing to forget.
    pub async fn delete_mcp_upstream_token(
        &self,
        tenant: &TenantRow,
        server_id: Uuid,
        account_id: AccountId,
        agent_id: Option<Uuid>,
    ) -> Result<bool, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        let result = sqlx::query(
            "DELETE FROM tenant.mcp_upstream_tokens
             WHERE server_id = $1 AND account_id = $2 AND agent_id IS NOT DISTINCT FROM $3",
        )
        .bind(server_id)
        .bind(account_id.uuid())
        .bind(agent_id)
        .execute(&pool)
        .await?;
        Ok(result.rows_affected() > 0)
    }

    /// Record a pending connect: the sealed PKCE verifier under a public nonce.
    pub async fn mcp_oauth_state_put(
        &self,
        tenant: &TenantRow,
        server_id: Uuid,
        account_id: AccountId,
        nonce: &str,
        code_verifier_enc: &[u8],
        expires_at: OffsetDateTime,
    ) -> Result<(), StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        sqlx::query("DELETE FROM tenant.mcp_oauth_states WHERE expires_at <= now()")
            .execute(&pool)
            .await?;
        sqlx::query(
            "INSERT INTO tenant.mcp_oauth_states
               (id, server_id, account_id, nonce, code_verifier_enc, expires_at)
             VALUES ($1,$2,$3,$4,$5,$6)",
        )
        .bind(Uuid::now_v7())
        .bind(server_id)
        .bind(account_id.uuid())
        .bind(nonce)
        .bind(code_verifier_enc)
        .bind(expires_at)
        .execute(&pool)
        .await?;
        Ok(())
    }

    /// Consume a pending connect. Only the first caller receives it, so a replayed callback is a
    /// `None` rather than a second token exchange.
    pub async fn mcp_oauth_state_take(
        &self,
        tenant: &TenantRow,
        server_id: Uuid,
        nonce: &str,
    ) -> Result<Option<McpOauthStateRow>, StoreError> {
        let pool = self.tenant_pool(&tenant.db_name).await?;
        Ok(sqlx::query_as::<_, McpOauthStateRow>(
            "UPDATE tenant.mcp_oauth_states
             SET consumed_at = now()
             WHERE server_id = $1 AND nonce = $2 AND consumed_at IS NULL AND expires_at > now()
             RETURNING code_verifier_enc, account_id",
        )
        .bind(server_id)
        .bind(nonce)
        .fetch_optional(&pool)
        .await?)
    }
}
