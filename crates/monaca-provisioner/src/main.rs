use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use monaca_crypto::{Argon2Params, EnvKeyProvider, KeyProvider, hash_password, open_any};
use monaca_store::{Store, StoreConfig, TenantProvisionRequest};
use monaca_types::{AccountId, OrgId};
use tracing::{error, info, warn};
use uuid::Uuid;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init()
        .ok();

    let worker_id = required("MONACA_PROVISIONER_WORKER_ID")?;
    let cluster_id = required("MONACA_PROVISIONER_CLUSTER_ID")?
        .parse::<Uuid>()
        .context("MONACA_PROVISIONER_CLUSTER_ID must be a UUID")?;
    let keys = keyring()?;

    // Coordinator connections use the control DSN only. Cluster admin credentials are fetched
    // from encrypted metadata for each claimed cluster and are used only by the executor Store.
    let mut control_config = StoreConfig::from_env();
    control_config.admin_url = control_config.control_url.clone();
    control_config.app_url = Some(control_config.control_url.clone());
    control_config.allow_control_db_user = false;
    let coordinator = Arc::new(Store::connect(control_config.clone()).await?);

    info!(%worker_id, %cluster_id, "provisioner worker started");
    loop {
        match coordinator
            .claim_provision_job_for_cluster(&worker_id, Some(cluster_id))
            .await
        {
            Ok(Some(job)) => {
                let heartbeat_store = Arc::clone(&coordinator);
                let heartbeat_worker = worker_id.clone();
                let heartbeat = tokio::spawn(async move {
                    let mut interval = tokio::time::interval(Duration::from_secs(30));
                    interval.tick().await;
                    loop {
                        interval.tick().await;
                        if let Err(err) = heartbeat_store
                            .renew_provision_job_lease(job.id, &heartbeat_worker)
                            .await
                        {
                            error!(job_id = %job.id, %err, "could not renew provision job lease");
                            break;
                        }
                    }
                });

                let result = execute_job(
                    &coordinator,
                    &control_config,
                    &keys,
                    &worker_id,
                    cluster_id,
                    &job,
                )
                .await;
                heartbeat.abort();
                match result {
                    Ok(()) => {
                        info!(job_id = %job.id, tenant_id = %job.tenant_id, "tenant provisioning completed")
                    }
                    Err(err) => {
                        error!(job_id = %job.id, tenant_id = %job.tenant_id, %err, "tenant provisioning failed; job will retry");
                        if let Err(mark_err) = coordinator
                            .fail_provision_job(job.id, &worker_id, &format!("{err:#}"))
                            .await
                        {
                            error!(job_id = %job.id, %mark_err, "could not release failed provision job");
                        }
                    }
                }
            }
            Ok(None) => tokio::time::sleep(Duration::from_secs(1)).await,
            Err(err) => {
                error!(%err, "could not claim tenant provision job");
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

async fn execute_job(
    coordinator: &Store,
    control_config: &StoreConfig,
    keys: &[[u8; 32]],
    worker_id: &str,
    cluster_id: Uuid,
    job: &monaca_store::ProvisionJobRow,
) -> anyhow::Result<()> {
    if job.cluster_id != cluster_id || job.kind != "tenant.create" {
        bail!("claimed job does not belong to this worker's cluster or supported job kind");
    }
    let tenant = coordinator.tenant_by_id(job.tenant_id).await?;
    if tenant.cluster_id != cluster_id {
        bail!("tenant cluster does not match the job cluster");
    }

    let admin_sealed = coordinator.cluster_admin_dsn_enc(cluster_id).await?;
    let admin_url = String::from_utf8(open_any(keys, &admin_sealed)?)
        .context("cluster admin DSN metadata is not UTF-8")?;
    let mut executor_config = control_config.clone();
    executor_config.admin_url = admin_url;
    executor_config.allow_admin_pool = true;
    // DDL and tenant migration traffic must use the cluster admin pool. The app-control handle is
    // intentionally attached to the control database and is not used for DDL.
    executor_config.app_url = Some(executor_config.control_url.clone());
    executor_config.allow_control_db_user = false;
    let executor = Store::connect(executor_config).await?;

    let sealed_request = job
        .request_enc
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("tenant provisioning job has no encrypted request"))?;
    let request_json = open_any(keys, sealed_request)
        .context("tenant provisioning request could not be opened")?;
    let request: TenantProvisionRequest = serde_json::from_slice(&request_json)
        .context("tenant provisioning request is malformed")?;

    executor.prepare_tenant_database(&tenant).await?;
    let app_user = std::env::var("MONACA_APP_DB_USER").unwrap_or_else(|_| "monaca_app".into());
    let app_password = app_password()?;
    executor
        .provision_app_role_for_tenant(&tenant, &app_user, &app_password)
        .await?;

    let org = match executor
        .orgs(&tenant)
        .await?
        .into_iter()
        .find(|org| org.slug == "acme")
    {
        Some(org) => org,
        None => {
            executor
                .provision_org(&tenant, "acme", OrgId::new(), true)
                .await?
        }
    };
    // `provision_org` may have created the app-role membership after the first grant pass.
    executor
        .provision_app_role_for_tenant(&tenant, &app_user, &app_password)
        .await?;

    let password_phc = hash_password(request.admin_password.clone(), Argon2Params::from_env())
        .await
        .context("hashing tenant administrator password")?;
    let account = match executor
        .account_by_email(&tenant, &request.admin_email)
        .await?
    {
        Some((account, _)) => account,
        None => {
            executor
                .create_account(
                    &tenant,
                    AccountId::new(),
                    &request.admin_email,
                    "Tenant Admin",
                    Some(&password_phc),
                    true,
                    None,
                    None,
                    None,
                )
                .await?
        }
    };
    let org = executor.org_by_slug(&tenant, "acme").await?;
    let mut org_tx = executor.begin_org(&org.ctx(&tenant)).await?;
    executor
        .org_member_add(&mut *org_tx, account.account_id(), "owner")
        .await?;
    org_tx.commit().await?;

    let admin_phc = hash_password(
        request.admin_client_secret.clone(),
        Argon2Params::from_env(),
    )
    .await
    .context("hashing tenant administrator client secret")?;
    executor
        .create_client(
            &tenant,
            &request.admin_client_id,
            "Tenant Automation",
            "confidential",
            Some(&admin_phc),
            "client_secret_basic",
            None,
            &["monaca:admin".to_owned()],
            &["client_credentials".to_owned()],
            &[],
            &[],
        )
        .await?;
    executor
        .create_client(
            &tenant,
            &request.login_client_id,
            "Tenant Login",
            "public",
            None,
            "none",
            None,
            &[
                "openid".to_owned(),
                "profile".to_owned(),
                "email".to_owned(),
                "offline_access".to_owned(),
            ],
            &["authorization_code".to_owned(), "refresh_token".to_owned()],
            std::slice::from_ref(&request.login_redirect_uri),
            &[],
        )
        .await?;
    info!(tenant_id = %tenant.id, org_id = %org.id, attempts = job.attempts, "tenant schema and default org ready");
    coordinator
        .complete_provision_job(job.id, worker_id)
        .await?;
    Ok(())
}

fn keyring() -> anyhow::Result<Vec<[u8; 32]>> {
    let production = matches!(
        std::env::var("MONACA_ENV").as_deref(),
        Ok("prod" | "production")
    );
    let current = std::env::var("MONACA_KEK")
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            std::env::var("MONACA_DEV_KEK")
                .ok()
                .filter(|value| !value.is_empty())
        });
    let current = match (current, production) {
        (Some(value), _) => value,
        (None, true) => bail!("MONACA_KEK is required by the provisioner in production"),
        (None, false) => "11".repeat(32),
    };
    let previous = std::env::var("MONACA_KEK_PREVIOUS")
        .ok()
        .filter(|value| !value.is_empty());
    let provider = EnvKeyProvider::from_hex_with_previous(&current, previous.as_deref())?;
    let mut keys = vec![*provider.platform_kek()];
    if let Some(previous) = provider.previous_platform_kek() {
        keys.push(previous);
    }
    Ok(keys)
}

fn app_password() -> anyhow::Result<String> {
    if let Ok(password) = std::env::var("MONACA_APP_DB_PASSWORD")
        && !password.is_empty()
    {
        return Ok(password);
    }
    if matches!(
        std::env::var("MONACA_ENV").as_deref(),
        Ok("prod" | "production")
    ) {
        bail!("MONACA_APP_DB_PASSWORD is required by the provisioner in production");
    }
    warn!("MONACA_APP_DB_PASSWORD unset; using the documented development role password");
    Ok("monaca_app_dev".into())
}

fn required(name: &str) -> anyhow::Result<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .with_context(|| format!("{name} must be set"))
}
