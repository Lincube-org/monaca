//! The three migration sets — control, tenant and org — and their ledgers.
//!
//! Each target keeps its own `_migrations` table, because a tenant database and each org schema
//! are provisioned at different times and must be able to say independently what has run. The
//! control plane keeps `migration_rollup`, a summary that a `monaca-server migrate` run can print
//! without opening every tenant database.
//!
//! Files are applied with `sqlx::raw_sql`, which runs a multi-statement script. Statements are
//! `IF NOT EXISTS` so a re-run after a crash is harmless; the ledger is what decides whether a
//! migration runs, and a checksum mismatch is a hard error (§4.1).

use sha2::{Digest, Sha256};
use sqlx::{PgConnection, PgPool};

use crate::module_migrations::{ModuleScope, apply_module_migrations};
use crate::{StoreError, q};

/// What one migration run did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MigrationReport {
    /// Versions applied by this run, ascending.
    pub applied: Vec<i64>,
    /// Versions already recorded with the same checksum.
    pub skipped: usize,
}

impl MigrationReport {
    /// Whether this run changed anything.
    pub fn is_empty(&self) -> bool {
        self.applied.is_empty()
    }
}

/// The control-plane set.
const CONTROL: &[(i64, &str, &str)] = &[
    (
        1,
        "control schema (§5.3)",
        include_str!("../migrations/control.sql"),
    ),
    (
        2,
        "email-connector index (§5.3)",
        include_str!("../migrations/control_2.sql"),
    ),
    (
        3,
        "tenant lifecycle: the archived state (§5.3)",
        include_str!("../migrations/control_3.sql"),
    ),
    (
        4,
        "delivery-connector index (§5.3)",
        include_str!("../migrations/control_4.sql"),
    ),
    (
        5,
        "custom tenant hostnames (§5.8)",
        include_str!("../migrations/control_5.sql"),
    ),
    (
        6,
        "shared authentication IP rate-limit buckets (§6.2)",
        include_str!("../migrations/control_6.sql"),
    ),
    (
        7,
        "tenant provisioning jobs (§5.3)",
        include_str!("../migrations/control_7.sql"),
    ),
    (
        8,
        "shared gateway BFF sessions and login tickets (§9)",
        include_str!("../migrations/control_8.sql"),
    ),
    (
        9,
        "shared module capability replay claims (§9)",
        include_str!("../migrations/control_9.sql"),
    ),
    (
        10,
        "module capability replay functions with clock skew tolerance (§9)",
        include_str!("../migrations/control_10.sql"),
    ),
    (
        11,
        "encrypted tenant provisioning requests",
        include_str!("../migrations/control_11.sql"),
    ),
];

/// The tenant set (§5.6). Applied to each tenant database after `CREATE DATABASE`.
const TENANT: &[(i64, &str, &str)] = &[
    (
        1,
        "tenant schema (§5.6)",
        include_str!("../migrations/tenant.sql"),
    ),
    (
        2,
        "protocol completeness: PAR, DPoP, refresh families, token revocation (M1)",
        include_str!("../migrations/tenant_2.sql"),
    ),
    (
        3,
        "sessions and RP-initiated logout (M1)",
        include_str!("../migrations/tenant_3.sql"),
    ),
    (
        4,
        "email verification codes: sign-up, passwordless sign-in and password reset (M1)",
        include_str!("../migrations/tenant_4.sql"),
    ),
    (
        5,
        "MFA backup codes (M1)",
        include_str!("../migrations/tenant_5.sql"),
    ),
    (
        6,
        "WebAuthn passkeys (M1)",
        include_str!("../migrations/tenant_6.sql"),
    ),
    (
        7,
        "case-insensitive usernames as a sign-in identifier (M1)",
        include_str!("../migrations/tenant_7.sql"),
    ),
    (
        8,
        "email change codes from the account centre (M1)",
        include_str!("../migrations/tenant_8.sql"),
    ),
    (
        9,
        "social (OAuth2) connectors and linked identities (M1)",
        include_str!("../migrations/tenant_9.sql"),
    ),
    (
        10,
        "trusted browsers that skip the second factor (M1)",
        include_str!("../migrations/tenant_10.sql"),
    ),
    (
        11,
        "self-service account deletion codes (M1)",
        include_str!("../migrations/tenant_11.sql"),
    ),
    (
        12,
        "one-time sign-in links (M1)",
        include_str!("../migrations/tenant_12.sql"),
    ),
    (
        13,
        "RBAC roles and account assignments (M1)",
        include_str!("../migrations/tenant_13.sql"),
    ),
    (
        14,
        "hosted sign-in switches: sign-up, password and email code (M1)",
        include_str!("../migrations/tenant_14.sql"),
    ),
    (
        15,
        "registered API resources and their scopes (M1)",
        include_str!("../migrations/tenant_15.sql"),
    ),
    (
        16,
        "organization email domains for just-in-time membership (M1)",
        include_str!("../migrations/tenant_16.sql"),
    ),
    (
        17,
        "organization invitations accepted at sign-in (M1)",
        include_str!("../migrations/tenant_17.sql"),
    ),
    (
        18,
        "enterprise SSO (OIDC federation) connectors and their states (M1)",
        include_str!("../migrations/tenant_18.sql"),
    ),
    (
        19,
        "tenant MFA policy: enable second factors and require enrollment (M1)",
        include_str!("../migrations/tenant_19.sql"),
    ),
    (
        20,
        "outbound webhook subscriptions and their delivery log (M1)",
        include_str!("../migrations/tenant_20.sql"),
    ),
    (
        21,
        "tenant password policy: the minimum accepted password length (M1)",
        include_str!("../migrations/tenant_21.sql"),
    ),
    (
        22,
        "tenant branding: display name, logo, primary colour and legal links (M1)",
        include_str!("../migrations/tenant_22.sql"),
    ),
    (
        23,
        "tenant session and refresh-token lifetimes (M1)",
        include_str!("../migrations/tenant_23.sql"),
    ),
    (
        24,
        "tenant password complexity: minimum character types (M1)",
        include_str!("../migrations/tenant_24.sql"),
    ),
    (
        25,
        "tenant custom CSS for the hosted page (M1)",
        include_str!("../migrations/tenant_25.sql"),
    ),
    (
        26,
        "tenant password rejection rules (M1)",
        include_str!("../migrations/tenant_26.sql"),
    ),
    (
        27,
        "tenant password word list (M1)",
        include_str!("../migrations/tenant_27.sql"),
    ),
    (
        28,
        "application-level custom CSS (M1)",
        include_str!("../migrations/tenant_28.sql"),
    ),
    (
        29,
        "passkey sign-in switch (M1)",
        include_str!("../migrations/tenant_29.sql"),
    ),
    (
        30,
        "account avatar URL (M1)",
        include_str!("../migrations/tenant_30.sql"),
    ),
    (
        31,
        "trusted-device policy (M1)",
        include_str!("../migrations/tenant_31.sql"),
    ),
    (
        32,
        "enterprise SSO switch (M1)",
        include_str!("../migrations/tenant_32.sql"),
    ),
    (
        33,
        "branding: dark logo, favicon and contact links (M1)",
        include_str!("../migrations/tenant_33.sql"),
    ),
    (
        34,
        "registration policy and sign-up profile fields (M1)",
        include_str!("../migrations/tenant_34.sql"),
    ),
    (
        35,
        "third-party consent grants (M1)",
        include_str!("../migrations/tenant_35.sql"),
    ),
    (
        36,
        "per-purpose email templates (M1)",
        include_str!("../migrations/tenant_36.sql"),
    ),
    (
        37,
        "CAPTCHA and login-failure lockout (M1)",
        include_str!("../migrations/tenant_37.sql"),
    ),
    (
        38,
        "per-application CORS allowed origins (M1)",
        include_str!("../migrations/tenant_38.sql"),
    ),
    (
        39,
        "tenant language and custom sign-in copy (M1)",
        include_str!("../migrations/tenant_39.sql"),
    ),
    (
        40,
        "HTTP email connector and outbox delivery (M1)",
        include_str!("../migrations/tenant_40.sql"),
    ),
    (
        41,
        "hCaptcha as a CAPTCHA provider (M1)",
        include_str!("../migrations/tenant_41.sql"),
    ),
    (
        42,
        "username policy and display case (M1)",
        include_str!("../migrations/tenant_42.sql"),
    ),
    (
        43,
        "remembered and one-shot consent (M1)",
        include_str!("../migrations/tenant_43.sql"),
    ),
    (
        44,
        "Cap proof-of-work CAPTCHA (M1)",
        include_str!("../migrations/tenant_44.sql"),
    ),
    (
        45,
        "social provider presets and linking policy (M1)",
        include_str!("../migrations/tenant_45.sql"),
    ),
    (
        46,
        "per-endpoint tenant and client rate limits (M1)",
        include_str!("../migrations/tenant_46.sql"),
    ),
    (
        47,
        "row-backed interaction, TOTP enrollment and passkey challenge state (M1)",
        include_str!("../migrations/tenant_47.sql"),
    ),
    (
        48,
        "shared fixed-window rate-limit counters (M1)",
        include_str!("../migrations/tenant_48.sql"),
    ),
    (
        49,
        "remove the unused phone identifier kind (M1)",
        include_str!("../migrations/tenant_49.sql"),
    ),
    (
        50,
        "delivery channels, multilingual templates and retry backoff (M1)",
        include_str!("../migrations/tenant_50.sql"),
    ),
    (
        51,
        "session-bound refresh tokens (M1)",
        include_str!("../migrations/tenant_51.sql"),
    ),
    (
        52,
        "audit query indexes (M1)",
        include_str!("../migrations/tenant_52.sql"),
    ),
    (
        53,
        "usage counters and the account quota (M1)",
        include_str!("../migrations/tenant_53.sql"),
    ),
    (
        54,
        "role update timestamps (M1)",
        include_str!("../migrations/tenant_54.sql"),
    ),
    (
        55,
        "SAML connectors and one-time state (M1)",
        include_str!("../migrations/tenant_55.sql"),
    ),
    (
        56,
        "SAML session bindings for IdP-initiated logout (M1)",
        include_str!("../migrations/tenant_56.sql"),
    ),
    (
        57,
        "SAML LogoutRequest replay (M1)",
        include_str!("../migrations/tenant_57.sql"),
    ),
    (
        58,
        "signing key rotation, overlap and client assertion replay (M2)",
        include_str!("../migrations/tenant_58.sql"),
    ),
    (
        59,
        "session idle timeout and sliding expiration (M2)",
        include_str!("../migrations/tenant_59.sql"),
    ),
    (
        60,
        "dynamic client registration policy and client quota (M2)",
        include_str!("../migrations/tenant_60.sql"),
    ),
    (
        61,
        "RFC 8628 device authorizations (M2)",
        include_str!("../migrations/tenant_61.sql"),
    ),
    (
        62,
        "China social providers (Batch P)",
        include_str!("../migrations/tenant_62.sql"),
    ),
    (
        63,
        "China delivery providers (Batch P)",
        include_str!("../migrations/tenant_63.sql"),
    ),
    (
        64,
        "Phone number as a sign-in identifier (ADR-0005)",
        include_str!("../migrations/tenant_64.sql"),
    ),
    (
        65,
        "API keys for automation (R5-04)",
        include_str!("../migrations/tenant_65.sql"),
    ),
    (
        66,
        "Webhook dead letters, replay and idempotency (R8-04)",
        include_str!("../migrations/tenant_66.sql"),
    ),
    (
        67,
        "Synchronous hooks (R8-03)",
        include_str!("../migrations/tenant_67.sql"),
    ),
    (
        68,
        "Breached-password check (R2-05)",
        include_str!("../migrations/tenant_68.sql"),
    ),
    (
        69,
        "CIBA backchannel approvals (R6-02)",
        include_str!("../migrations/tenant_69.sql"),
    ),
    (
        70,
        "Revocation log for verifier streaming (R6-04)",
        include_str!("../migrations/tenant_70.sql"),
    ),
    (
        71,
        "SCIM API keys bound to one organisation (R3-01, ADR-0007)",
        include_str!("../migrations/tenant_71.sql"),
    ),
    (
        72,
        "Tenant-defined account custom fields (R3-04)",
        include_str!("../migrations/tenant_72.sql"),
    ),
    (
        73,
        "Bulk account import bookkeeping (R3-05)",
        include_str!("../migrations/tenant_73.sql"),
    ),
    (
        74,
        "LDAP/AD connectors (R3-02, ADR-0008)",
        include_str!("../migrations/tenant_74.sql"),
    ),
    (
        75,
        "Back-channel logout endpoints (R1-04)",
        include_str!("../migrations/tenant_75.sql"),
    ),
    (
        76,
        "Step-up authentication: acr/amr on the code (R1-05)",
        include_str!("../migrations/tenant_76.sql"),
    ),
    (
        77,
        "Workload identity federation trust rows (R4-06)",
        include_str!("../migrations/tenant_77.sql"),
    ),
    (
        78,
        "Workload trust names a grant rather than a scope ceiling (R4-06)",
        include_str!("../migrations/tenant_78.sql"),
    ),
    (
        79,
        "mTLS client certificates (R1-08)",
        include_str!("../migrations/tenant_79.sql"),
    ),
    (
        80,
        "mTLS joins the permitted client auth methods (R1-08)",
        include_str!("../migrations/tenant_80.sql"),
    ),
    (
        81,
        "Invitation acceptance tokens (R3-07)",
        include_str!("../migrations/tenant_81.sql"),
    ),
    (
        82,
        "Risk-driven step-up flag (R2-04)",
        include_str!("../migrations/tenant_82.sql"),
    ),
    (
        83,
        "SAML SP signing keys (R4-03)",
        include_str!("../migrations/tenant_83.sql"),
    ),
    (
        84,
        "Client id metadata documents (R1-10)",
        include_str!("../migrations/tenant_84.sql"),
    ),
    (
        85,
        "audit checkpoint signing key (R6-06)",
        include_str!("../migrations/tenant_85.sql"),
    ),
    (
        86,
        "instance-level authorization policies (R5-02)",
        include_str!("../migrations/tenant_86.sql"),
    ),
    (
        87,
        "mTLS clients hold no secret (R1-08)",
        include_str!("../migrations/tenant_87.sql"),
    ),
    (
        88,
        "per-connector acceptance of encrypted assertions (R4-04)",
        include_str!("../migrations/tenant_88.sql"),
    ),
    (
        89,
        "SSO state carries the PKCE verifier and OIDC nonce (P0 OIDC validation)",
        include_str!("../migrations/tenant_89.sql"),
    ),
    (
        90,
        "SCIM externalId persistence (R3-01)",
        include_str!("../migrations/tenant_90.sql"),
    ),
    (
        91,
        "Password history, expiry and forced change (R2)",
        include_str!("../migrations/tenant_91.sql"),
    ),
    (
        92,
        "Application access rules (R3)",
        include_str!("../migrations/tenant_92.sql"),
    ),
    (
        93,
        "LDAP connector CA bundle for LDAPS and StartTLS (R3-02)",
        include_str!("../migrations/tenant_93.sql"),
    ),
    (
        94,
        "External MCP server registry (R3)",
        include_str!("../migrations/tenant_94.sql"),
    ),
    (
        95,
        "MCP Token Vault and OAuth connect state (R3)",
        include_str!("../migrations/tenant_95.sql"),
    ),
    (
        96,
        "agent identity revocation events (R6-04)",
        include_str!("../migrations/tenant_96.sql"),
    ),
    (
        97,
        "persist registered OAuth grant types and restrict metadata clients",
        include_str!("../migrations/tenant_97.sql"),
    ),
    (
        98,
        "allocate audit sequence numbers transactionally",
        include_str!("../migrations/tenant_98.sql"),
    ),
    (
        99,
        "allow the tenant-wide SMS daily budget",
        include_str!("../migrations/tenant_99.sql"),
    ),
    (
        100,
        "restrict org roles to org-scoped tenant writes",
        include_str!("../migrations/tenant_100.sql"),
    ),
    (
        101,
        "bounded retention for expired tenant state",
        include_str!("../migrations/tenant_101.sql"),
    ),
    (
        102,
        "single-use TOTP time steps",
        include_str!("../migrations/tenant_102.sql"),
    ),
    (
        103,
        "single-use workload federation assertions",
        include_str!("../migrations/tenant_103.sql"),
    ),
    (
        104,
        "CIBA decoys for unknown login hints",
        include_str!("../migrations/tenant_104.sql"),
    ),
    (
        105,
        "seal newly generated MFA recovery codes",
        include_str!("../migrations/tenant_105.sql"),
    ),
];

/// The org template (§5.7). Applied to a fresh `org_<oshort>` schema and replayed on every
/// existing one by `monaca-server migrate`, so an org created before a migration existed catches up.
const ORG: &[(i64, &str, &str)] = &[
    (
        1,
        "org schema (§5.7)",
        include_str!("../migrations/org.sql"),
    ),
    (
        2,
        "organization roles and member role assignments (M1)",
        include_str!("../migrations/org_2.sql"),
    ),
    (
        3,
        "user groups, membership and role bindings (R3-03, ADR-0006)",
        include_str!("../migrations/org_3.sql"),
    ),
    (
        4,
        "signed audit chain checkpoints (R6-06)",
        include_str!("../migrations/org_4.sql"),
    ),
    (
        5,
        "allocate audit sequence numbers transactionally",
        include_str!("../migrations/org_5.sql"),
    ),
];

// R3-03's role model is settled in ADR-0006: groups are organisation-scoped and bind this schema's
// `roles` (resource scopes), not `tenant.roles` (management-API permissions).

/// Apply the control-plane set.
pub async fn apply_control(pool: &PgPool) -> Result<MigrationReport, StoreError> {
    let mut tx = pool.begin().await?;
    sqlx::query(LEDGER).execute(&mut *tx).await?;

    let mut report = MigrationReport::default();
    for (version, description, sql) in CONTROL {
        if apply_one(&mut tx, *version, description, sql).await? {
            report.applied.push(*version);
            record_rollup(&mut tx, "control", *version, description, sql).await?;
        } else {
            report.skipped += 1;
        }
    }

    tx.commit().await?;
    Ok(report)
}

/// Apply the tenant set to one tenant database.
pub async fn apply_tenant(pool: &PgPool, _short: &str) -> Result<MigrationReport, StoreError> {
    let mut tx = pool.begin().await?;

    // `tenant` is the one schema whose name is fixed (§5.1), and it is always fully qualified in
    // application SQL. Inside the migration the search_path makes the DDL readable.
    sqlx::query("CREATE SCHEMA IF NOT EXISTS tenant")
        .execute(&mut *tx)
        .await?;
    sqlx::query("SET LOCAL search_path = tenant")
        .execute(&mut *tx)
        .await?;
    sqlx::query(LEDGER).execute(&mut *tx).await?;

    let mut report = MigrationReport::default();
    for (version, description, sql) in TENANT {
        if apply_one(&mut tx, *version, description, sql).await? {
            report.applied.push(*version);
        } else {
            report.skipped += 1;
        }
    }

    // Built-in copy is seed data, not a migration statement: the JSON resources are the editable
    // form. `ON CONFLICT DO NOTHING` keeps a tenant's override and re-seeds a locale an operator
    // deliberately removed on the next migrate.
    for row in crate::templates::builtins() {
        sqlx::query(
            "INSERT INTO message_templates (purpose, locale, channel, subject, body)
             VALUES ($1,$2,$3,$4,$5) ON CONFLICT (purpose, locale) DO NOTHING",
        )
        .bind(row.purpose)
        .bind(row.locale)
        .bind(row.channel)
        .bind(row.subject)
        .bind(row.body)
        .execute(&mut *tx)
        .await?;
    }

    apply_module_migrations(&mut *tx, ModuleScope::Tenant).await?;

    tx.commit().await?;
    Ok(report)
}

/// Apply the org template inside an already-open provisioning transaction.
///
/// The caller has created the schema and is responsible for the role grants; this function only
/// creates the tables and records the ledger row. It deliberately does not re-create the schema:
/// `provision_org` already did, and a second `IF NOT EXISTS` would only emit a notice.
pub async fn apply_org(
    tx: &mut PgConnection,
    schema: &str,
    _tenant_short: &str,
    _org_short: &str,
) -> Result<MigrationReport, StoreError> {
    sqlx::query(q(format!(
        "SET LOCAL search_path = {}",
        crate::quote_ident(schema)
    )))
    .execute(&mut *tx)
    .await?;
    sqlx::query(LEDGER).execute(&mut *tx).await?;

    // The control-plane `migration_rollup` lives in the control database, not here; the org's own
    // `_migrations` ledger is the authority for this schema. `monaca-server migrate` aggregates the
    // rollup from the control side.
    let mut report = MigrationReport::default();
    for (version, description, sql) in ORG {
        if apply_one(tx, *version, description, sql).await? {
            report.applied.push(*version);
        } else {
            report.skipped += 1;
        }
    }

    apply_module_migrations(tx, ModuleScope::Org).await?;

    Ok(report)
}

/// The per-target ledger. `_migrations` is unqualified because the search_path is set by the
/// caller; the control plane uses `public`.
const LEDGER: &str = "CREATE TABLE IF NOT EXISTS _migrations (
    version     bigint PRIMARY KEY,
    description text NOT NULL,
    checksum    text NOT NULL,
    applied_at  timestamptz NOT NULL DEFAULT now()
)";

/// Apply one migration if it is not recorded. Returns whether it ran.
async fn apply_one(
    tx: &mut PgConnection,
    version: i64,
    description: &str,
    sql: &str,
) -> Result<bool, StoreError> {
    let checksum = checksum(sql);
    let recorded: Option<(String,)> =
        sqlx::query_as("SELECT checksum FROM _migrations WHERE version = $1")
            .bind(version)
            .fetch_optional(&mut *tx)
            .await?;

    if let Some((recorded,)) = recorded {
        if recorded != checksum {
            return Err(StoreError::MigrationChecksum {
                version,
                recorded,
                computed: checksum,
            });
        }
        return Ok(false);
    }

    sqlx::raw_sql(q(sql.to_owned())).execute(&mut *tx).await?;
    sqlx::query("INSERT INTO _migrations (version, description, checksum) VALUES ($1,$2,$3)")
        .bind(version)
        .bind(description)
        .bind(&checksum)
        .execute(&mut *tx)
        .await?;
    Ok(true)
}

async fn record_rollup(
    tx: &mut PgConnection,
    target: &str,
    version: i64,
    description: &str,
    sql: &str,
) -> Result<(), StoreError> {
    sqlx::query(
        "INSERT INTO public.migration_rollup (target, version, description, checksum)
         VALUES ($1,$2,$3,$4) ON CONFLICT (target, version) DO NOTHING",
    )
    .bind(target)
    .bind(version)
    .bind(description)
    .bind(checksum(sql))
    .execute(&mut *tx)
    .await?;
    Ok(())
}

/// Lowercase hex SHA-256 of a migration file.
pub(crate) fn checksum(sql: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(sql.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sets_are_numbered_from_one() {
        assert_eq!(CONTROL[0].0, 1);
        assert_eq!(TENANT[0].0, 1);
        assert_eq!(ORG[0].0, 1);
    }

    #[test]
    fn every_set_has_a_description() {
        for (_, description, _) in CONTROL.iter().chain(TENANT).chain(ORG) {
            assert!(!description.is_empty());
        }
    }

    #[test]
    fn control_migrations_are_sequential_through_eleven() {
        for (idx, (version, _, _)) in CONTROL.iter().enumerate() {
            assert_eq!(*version, (idx + 1) as i64);
        }
        assert_eq!(CONTROL.last().map(|migration| migration.0), Some(11));
        assert!(CONTROL[5].2.contains("auth_ip_rate_buckets"));
        assert!(
            CONTROL[5]
                .2
                .contains("PRIMARY KEY (bucket_hash, endpoint, window_start)")
        );
        assert!(CONTROL[7].2.contains("gateway_sessions"));
        assert!(CONTROL[7].2.contains("gateway_login_tickets"));
        assert!(
            CONTROL[8]
                .2
                .contains("PRIMARY KEY (module_name, nonce_hash)")
        );
        assert!(CONTROL[8].2.contains("ENABLE ROW LEVEL SECURITY"));
        assert!(CONTROL[8].2.contains("FORCE ROW LEVEL SECURITY"));
        assert!(CONTROL[8].2.contains("expires_at <= now()"));
        assert!(CONTROL[9].2.contains("claim_module_capability"));
        assert!(CONTROL[10].2.contains("request_enc"));
    }

    #[test]
    fn the_tenant_set_does_not_create_the_schema() {
        // The migrator creates `tenant`; the file must not, or a future restore into a differently
        // named schema would silently create the wrong one.
        assert!(!TENANT[0].2.contains("CREATE SCHEMA"));
    }

    #[test]
    fn the_org_set_does_not_pick_its_own_schema() {
        let sql = ORG[0].2;
        assert!(!sql.contains("CREATE SCHEMA"));
        assert!(!sql.contains("SET search_path"));
    }

    #[test]
    fn a_checksum_is_stable_and_sensitive() {
        assert_eq!(checksum("a"), checksum("a"));
        assert_ne!(checksum("a"), checksum("b"));
        assert_eq!(checksum("a").len(), 64);
    }

    #[test]
    fn the_ledger_is_idempotent() {
        assert!(LEDGER.contains("IF NOT EXISTS"));
    }

    #[test]
    fn tenant_migrations_are_sequential_through_105() {
        for (idx, (version, _, _)) in TENANT.iter().enumerate() {
            assert_eq!(*version, (idx + 1) as i64);
        }
        assert_eq!(TENANT.last().map(|t| t.0), Some(105));
        assert!(TENANT[90].2.contains("password_history"));
        assert!(TENANT[90].2.contains("password_must_change"));
        assert!(TENANT[91].2.contains("client_access_rules"));
        assert!(TENANT[92].2.contains("tls_ca_pem"));
        assert!(TENANT[93].2.contains("mcp_servers"));
        assert!(TENANT[94].2.contains("mcp_upstream_tokens"));
        assert!(TENANT[94].2.contains("mcp_oauth_states"));
        assert!(TENANT[98].2.contains("'sms'"));
        assert!(TENANT[99].2.contains("publish_org_revocation"));
        assert!(TENANT[100].2.contains("webhook_deliveries_retention_idx"));
        assert!(TENANT[101].2.contains("last_totp_step"));
        assert!(TENANT[102].2.contains("workload_assertion_replays"));
        assert!(TENANT[103].2.contains("ciba_decoy_requests"));
        // R4-04: acceptance of encrypted assertions is a per-connector column that defaults to off.
        assert!(TENANT[87].2.contains("accept_encrypted_assertions"));
        // P0: the SSO round-trip must have a verifier to send and a nonce to compare.
        assert!(TENANT[88].2.contains("code_verifier_enc"));
        assert!(TENANT[88].2.contains("nonce"));
        assert!(TENANT[89].2.contains("scim_user_external_ids"));
        assert!(TENANT[57].2.contains("client_assertion_replays"));
        assert!(TENANT[57].2.contains("is_active"));
        assert!(TENANT[58].2.contains("session_idle_timeout_secs"));
        assert!(TENANT[58].2.contains("idle_expires_at"));
        assert!(TENANT[68].2.contains("ciba_requests"));
        assert!(TENANT[69].2.contains("revocation_log"));
        assert!(TENANT[70].2.contains("org_id"));
        assert!(TENANT[71].2.contains("custom_field_definitions"));
        assert!(TENANT[71].2.contains("account_custom_fields"));
        // R3-05: an import that applied must be replayable, which is what this table records.
        assert!(TENANT[72].2.contains("import_jobs"));
        assert!(TENANT[72].2.contains("idempotency_key"));
        assert!(TENANT[73].2.contains("ldap_connectors"));
        assert!(TENANT[73].2.contains("bind_password_sealed"));
        assert!(TENANT[74].2.contains("client_backchannel_logout"));
        assert!(TENANT[75].2.contains("acr"));
        assert!(TENANT[75].2.contains("amr"));
        assert!(TENANT[76].2.contains("workload_trust"));
        assert!(TENANT[77].2.contains("grant_id"));
        assert!(TENANT[78].2.contains("tls_client_cert_sha256"));
        assert!(TENANT[79].2.contains("tls_client_auth"));
        assert!(TENANT[80].2.contains("acceptance_token_hash"));
        assert!(TENANT[81].2.contains("mfa_adaptive"));
        assert!(TENANT[82].2.contains("saml_sp_keys"));
        assert!(TENANT[83].2.contains("metadata_url"));
        assert!(TENANT[84].2.contains("audit_checkpoint_keys"));
        assert!(TENANT[85].2.contains("instance_policies"));
        assert!(TENANT[86].2.contains("tls_client_auth"));
        assert!(TENANT[95].2.contains("agent"));
    }
}
