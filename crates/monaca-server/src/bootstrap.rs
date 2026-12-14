//! `monaca-server bootstrap` — seed the dev/CI tenants, accounts and clients (contract §5.6).

use std::sync::Arc;

use monaca_crypto::{hash_password, seal};
use monaca_store::Store;
use monaca_types::AccountId;

use crate::config::Config;
use crate::state::AppState;

/// Seed everything the walk-through needs. Idempotent.
///
/// The seed credentials (`MONACA_BOOTSTRAP_ADMIN_PASSWORD`,
/// `MONACA_BOOTSTRAP_ADMIN_CLIENT_SECRET`, `MONACA_CONSOLE_CLIENT_SECRET`) never overwrite an
/// existing row. The admin password is hashed only when the account is absent, and
/// `create_client`'s conflict update changes the name and logout URIs only — the stored
/// `secret_hash` is left alone (§5.6). Client secrets are hashed on every run because the
/// insert that carries them must still satisfy the row's check constraint.
pub async fn run(state: &Arc<AppState>) -> anyhow::Result<()> {
    let store = Arc::clone(&state.store);
    let config = Arc::clone(&state.config);
    let cluster_id = ensure_local_cluster(state).await?;

    for slug in ["system", "demo"] {
        let tenant = store
            .provision_tenant(slug, &config.public_base_url, cluster_id)
            .await?;
        tracing::info!(tenant = %tenant.slug, state = %tenant.state, "tenant ready");
    }

    let demo = store.tenant_by_slug("demo").await?;
    let orgs = store.orgs(&demo).await?;
    let acme = if let Some(org) = orgs.iter().find(|org| org.slug == "acme") {
        org.clone()
    } else {
        store
            .provision_org(&demo, "acme", monaca_types::OrgId::new(), true)
            .await?
    };

    // The admin account. An existing account keeps its stored password; the seed value is not
    // even hashed when the row is present.
    let (account, admin_created) = match store
        .account_by_email(&demo, &config.bootstrap_admin_email)
        .await?
    {
        Some((account, _)) => (account, false),
        None => {
            let phc = hash_password(config.bootstrap_admin_password.clone(), state.argon).await?;
            let account = store
                .create_account(
                    &demo,
                    AccountId::new(),
                    &config.bootstrap_admin_email,
                    "Dev Admin",
                    Some(&phc),
                    true,
                    None,
                    None,
                    None,
                )
                .await?;
            (account, true)
        }
    };
    tracing::info!(
        email = %config.bootstrap_admin_email,
        created = admin_created,
        "bootstrap admin account"
    );

    let ctx = acme.ctx(&demo);
    let mut tx = store.begin_org(&ctx).await?;
    store
        .org_member_add(&mut *tx, account.account_id(), "owner")
        .await?;
    tx.commit().await?;

    // The request path's login is provisioned here, after every tenant and org role exists. In
    // `prod` the password is a required seed value; outside it the documented dev default applies.
    if config.app_db_password.is_empty() {
        tracing::warn!(
            "MONACA_APP_DB_PASSWORD is empty; tenant pools cannot use the app login. Set it and \
             rerun bootstrap before starting the server."
        );
    } else {
        store
            .provision_app_role(&config.app_db_user, &config.app_db_password)
            .await?;
        tracing::info!(role = %config.app_db_user, "app role provisioned for every tenant");
    }

    // The two seeded clients. `create_client` refreshes the name and the redirect URIs on every
    // run, but its conflict update never touches `secret_hash`. The hash has to be supplied even
    // when the row exists: the attempted insert must satisfy `clients_check` before the conflict
    // is resolved.
    let console_phc = hash_password(config.console_client_secret.clone(), state.argon).await?;
    let console_redirects = console_redirect_uris(
        &config.public_base_url,
        config.console_redirect_uri.as_deref(),
        config.production,
    );
    store
        .create_client(
            &demo,
            &config.console_client_id,
            "Monaca Console",
            "confidential",
            Some(&console_phc),
            "client_secret_basic",
            None,
            &[
                "openid".into(),
                "profile".into(),
                "email".into(),
                "offline_access".into(),
                "monaca:admin".into(),
                // An API scope the user's roles must grant; requesting it without one is refused
                // (§6.1 scope grants).
                "tools:read".into(),
            ],
             &["authorization_code".into(), "refresh_token".into()],
            &console_redirects,
            &console_redirects,
        )
        .await?;

    let admin_phc = hash_password(config.admin_client_secret.clone(), state.argon).await?;
    store
        .create_client(
            &demo,
            "monaca-admin",
            "Monaca Automation",
            "confidential",
            Some(&admin_phc),
            "client_secret_basic",
            None,
            &["monaca:admin".into()],
             &["client_credentials".into()],
            &[],
            &[],
        )
        .await?;

    // Provision the signing key now rather than at the first token request.
    state
        .signing_key(&demo)
        .await
        .map_err(|err| anyhow::anyhow!("provisioning the tenant signing key: {err}"))?;

    tracing::info!(
        tenant = %config.console_tenant,
        org = %acme.slug,
        admin = %config.bootstrap_admin_email,
        "bootstrap complete"
    );
    Ok(())
}

/// The local cluster row, sealed with the platform KEK. `bootstrap` and `tenant create` share it.
pub(crate) async fn ensure_local_cluster(state: &Arc<AppState>) -> anyhow::Result<uuid::Uuid> {
    let store = &state.store;
    let control_url = store.config().control_url.as_str();
    let admin_url = store.config().admin_url.as_str();
    let admin_dsn = seal(state.keys.platform_kek(), admin_url.as_bytes())
        .map_err(|err| anyhow::anyhow!("sealing admin DSN: {err}"))?;
    let app_dsn = seal(
        state.keys.platform_kek(),
        state
            .config
            .app_database_url
            .as_deref()
            .unwrap_or(control_url)
            .as_bytes(),
    )
    .map_err(|err| anyhow::anyhow!("sealing the app DSN: {err}"))?;
    Ok(store.ensure_cluster("local", &admin_dsn, &app_dsn).await?)
}

/// Apply the control and tenant migration sets — `monaca-server migrate`.
pub async fn migrate(store: &Store, config: &Config) -> anyhow::Result<()> {
    if config.production && config.gateway_db_password.is_empty() {
        anyhow::bail!(
            "MONACA_GATEWAY_DB_PASSWORD is required for production migrations and role provisioning"
        );
    }

    let report = monaca_store::apply_control(store.control()).await?;
    tracing::info!(applied = ?report.applied, skipped = report.skipped, "control migrations");

    for tenant in store.tenants().await? {
        let pool = store.tenant_pool(&tenant.db_name).await?;
        let report = monaca_store::apply_tenant(&pool, &tenant.short).await?;
        tracing::info!(
            tenant = %tenant.slug,
            applied = ?report.applied,
            skipped = report.skipped,
            "tenant migrations"
        );
        for (slug, org_report) in store.migrate_orgs(&tenant).await? {
            tracing::info!(
                tenant = %tenant.slug,
                org = %slug,
                applied = ?org_report.applied,
                skipped = org_report.skipped,
                "org migrations"
            );
        }
        // Upgrade path for connectors created before the control-plane index existed. The
        // connector write path maintains the index from here on.
        store.reconcile_delivery_connector_index(&tenant).await?;

        // Same reason as the app role below, one level down: an org role's tenant-schema grants are
        // an enumerated list fixed at provisioning time, so a table added by a later migration is not
        // writable by orgs that already existed.
        let granted = store.regrant_org_roles(&tenant).await?;
        tracing::info!(tenant = %tenant.slug, statements = granted, "org role grants re-applied");
    }

    // Re-apply the request-path role's grants after every migration.
    //
    // `provision_app_role` used to run only in `bootstrap`, which meant a migration that introduced
    // a table with a `bigserial` key handed the app role table rights but not sequence rights — and
    // every INSERT into it failed as `permission denied for sequence …`. That is not a hypothetical:
    // it is how the revocation log (R6-04) first broke `POST /oauth2/revoke` with a 500 on an
    // upgraded deployment while a freshly bootstrapped one worked.
    //
    // Running it here makes `migrate` sufficient to bring an existing deployment up to date. The
    // password is not needed for a re-grant, so an empty `MONACA_APP_DB_PASSWORD` is skipped rather
    // than treated as an error — `migrate` must stay runnable in a context that has no app password.
    if !config.app_db_password.is_empty() {
        store
            .provision_app_role(&config.app_db_user, &config.app_db_password)
            .await?;
        tracing::info!(role = %config.app_db_user, "app role grants re-applied");
    }

    if config.module_db_password.is_empty() {
        tracing::warn!(
            "MONACA_MODULE_DB_PASSWORD is empty; module data-plane role was not provisioned"
        );
    } else {
        store
            .provision_module_role(&config.module_db_user, &config.module_db_password)
            .await?;
        tracing::info!(role = %config.module_db_user, "module data-plane role provisioned");
    }

    if config.gateway_db_password.is_empty() {
        tracing::warn!(
            "MONACA_GATEWAY_DB_PASSWORD is empty; gateway session role was not provisioned"
        );
    } else {
        store
            .provision_gateway_role(&config.gateway_db_user, &config.gateway_db_password)
            .await?;
        tracing::info!(role = %config.gateway_db_user, "gateway session role provisioned");
    }
    Ok(())
}

fn console_redirect_uris(
    public_base_url: &str,
    console_redirect_uri: Option<&str>,
    production: bool,
) -> Vec<String> {
    let mut uris = Vec::new();
    if let Some(uri) = console_redirect_uri
        .map(str::trim)
        .filter(|u| !u.is_empty())
    {
        uris.push(uri.to_owned());
    }
    let public_callback = format!("{}/bff/callback", public_base_url.trim_end_matches('/'));
    if !uris.contains(&public_callback) {
        uris.push(public_callback);
    }
    if !production {
        for dev_uri in [
            "http://localhost:5173/bff/callback",
            "http://localhost:8080/bff/callback",
        ] {
            if !uris.iter().any(|uri| uri == dev_uri) {
                uris.push(dev_uri.to_owned());
            }
        }
    }
    uris
}

#[cfg(test)]
mod tests {
    use super::console_redirect_uris;

    #[test]
    fn prod_registers_explicit_console_redirect_and_public_callback_without_localhost() {
        let uris = console_redirect_uris(
            "https://auth.lincube.top",
            Some("https://logto.lincube.top/bff/callback"),
            true,
        );
        assert_eq!(
            uris,
            vec![
                "https://logto.lincube.top/bff/callback",
                "https://auth.lincube.top/bff/callback",
            ]
        );
    }

    #[test]
    fn prod_deduplicates_when_console_redirect_matches_public_base() {
        let uris = console_redirect_uris(
            "https://auth.lincube.top/",
            Some("https://auth.lincube.top/bff/callback"),
            true,
        );
        assert_eq!(uris, vec!["https://auth.lincube.top/bff/callback"]);
    }

    #[test]
    fn dev_keeps_localhost_callbacks_for_ci_and_local_console() {
        let uris = console_redirect_uris("http://localhost:8080", None, false);
        assert_eq!(
            uris,
            vec![
                "http://localhost:8080/bff/callback",
                "http://localhost:5173/bff/callback",
            ]
        );
    }
}
