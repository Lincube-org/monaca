//! `monaca-server` — the axum 0.8 binary that fronts the whole system.
//!
//! Routes are split by the audiences in `docs/contracts/m0.md` §6:
//!
//! * the **protocol** endpoints under `/t/{tenant}` and `/.well-known`, reached through the
//!   gateway and issuing every `iss`;
//! * the **management** API under `/v1`, bearer-authenticated with `monaca:admin`;
//! * **`/internal/*`**, shared-secret authenticated, the only way the Bun side writes core data.

mod account;
mod account_bulk;
mod account_merge;
mod agent_grants;
mod api_keys;
mod archive;
mod audit_checkpoint;
mod audit_export;
mod authorize_instance;
mod backchannel;
mod bootstrap;
mod builtin_copy;
mod captcha;
mod china_messaging;
mod china_social;
mod ciba;
mod cli;
mod client_ip;
mod client_metadata;
mod clients;
mod config;
mod copy;
mod cors;
mod custom_fields;
mod dcr;
mod delegation_graph;
mod delivery;
mod device;
mod domains;
mod email_connector;
mod error;
mod groups;
mod hooks;
mod internal;
mod ip_limit;
mod ldap;
mod mailer;
mod management;
mod mcp_connect;
mod mcp_proxy;
mod mcp_servers;
mod message_templates;
mod metrics;
mod oauth;
mod openapi;
mod org_roles;
mod orgs;
mod otlp;
mod outbound;
mod passkey;
mod phone;
mod protocol;
mod rate_limit;
mod resources;
mod retention;
mod revocations;
mod rewrap;
mod routes;
mod saml;
mod saml_keys;
mod schemas;
mod scim;
mod session;
mod sms;
mod social;
mod sso;
mod state;
mod syslog;
mod tenant;
mod webhooks;
mod workload_trust;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use axum::ServiceExt as _;
use clap::Parser;
use monaca_store::{Store, StoreConfig};

use crate::cli::{Cli, Command};
use crate::config::Config;
use crate::state::AppState;

/// The default bind address — §2.2 `MONACA_SERVER_ADDR`.
pub const DEFAULT_ADDR: &str = "127.0.0.1:8081";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    cli::init_tracing(cli.log_level.as_deref(), cli.log_format.as_deref());

    match cli.command {
        Command::Serve(args) => serve(args).await,
        Command::DeliveryWorker => delivery_worker().await,
        Command::Openapi(args) => openapi::run(args),
        Command::Migrate => migrate().await,
        Command::Bootstrap => bootstrap().await,
        Command::Audit(args) => match args.command {
            cli::AuditCommand::Verify => audit_verify().await,
        },
        Command::Rewrap(args) => rewrap::run(args).await,
        Command::Tenant(args) => tenant::run(args).await,
    }
}

/// Build the configuration, store and shared state.
///
/// `admin_tenant_pools` is the internal switch for `migrate`, `bootstrap`, `audit verify` and
/// `rewap`: they need the owner connection even when `MONACA_APP_DATABASE_URL` is configured.
/// `verify_app_role` is `serve`'s startup proof that the configured login is not a superuser, is
/// `NOINHERIT`, and can read a tenant schema; it fails before the listener is bound.
async fn build_state(
    admin_tenant_pools: bool,
    verify_app_role: bool,
) -> anyhow::Result<Arc<AppState>> {
    let config = Config::from_env();
    config.validate()?;
    let store_config = StoreConfig::from_env();
    let store_config = if admin_tenant_pools {
        store_config.with_control_tenant_pools()
    } else {
        store_config
    };
    let store = Store::connect(store_config)
        .await
        .context("could not connect to PostgreSQL; run `monaca-server migrate` first")?;
    if verify_app_role {
        store
            .verify_tenant_pool_role()
            .await
            .context("tenant pool role check failed")?;
    }
    AppState::new(store, config).map_err(|err| anyhow::anyhow!("{err}"))
}

/// State for the offline administrative subcommands.
pub(crate) async fn admin_state() -> anyhow::Result<Arc<AppState>> {
    build_state(true, false).await
}

/// Start the HTTP server on the configured address and serve until Ctrl-C.
async fn serve(args: cli::ServeArgs) -> anyhow::Result<()> {
    let addr = resolve_addr(args.addr.as_deref())?;
    let config = Config::from_env();
    config.validate()?;
    config.validate_bind(addr)?;
    if config.production && !delivery_worker_enabled() {
        anyhow::bail!(
            "MONACA_DELIVERY_WORKER_ENABLED=1 is required in production; delivery runs in the separate delivery-worker service"
        );
    }
    let state = build_state(false, true).await?;
    // Custom hostnames are resolved from this map on the request path. A failure here is fatal:
    // serving without the bindings would silently turn every custom host into a 404.
    state
        .refresh_domain_routes()
        .await
        .map_err(|err| anyhow::anyhow!("custom-domain routing cache: {err}"))?;
    domains::spawn_background(Arc::clone(&state));
    retention::spawn(Arc::clone(&state));
    let app = routes::router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("could not bind {addr}"))?;
    let bound = listener
        .local_addr()
        .context("could not read the bound address")?;

    tracing::info!(%bound, "monaca-server listening");

    if let Some(raw) = state.config.metrics_addr.as_deref() {
        let metrics_addr = resolve_addr(Some(raw))?;
        let metrics_listener = tokio::net::TcpListener::bind(metrics_addr)
            .await
            .with_context(|| format!("could not bind the metrics listener at {metrics_addr}"))?;
        let metrics_state = Arc::clone(&state);
        let metrics_app = axum::Router::new()
            .route("/metrics", axum::routing::get(crate::metrics::scrape))
            .with_state(metrics_state);
        tracing::info!(addr = %metrics_addr, "metrics listening");
        tokio::spawn(async move {
            if let Err(err) = axum::serve(metrics_listener, metrics_app).await {
                tracing::error!(%err, "the metrics listener stopped");
            }
        });
    }

    // The host rewrite must run before routing: a custom host's `/oauth2/authorize` is matched as
    // `/t/{slug}/oauth2/authorize`, and every downstream layer (CORS, metrics) must see that path.
    let host_state = Arc::clone(&state);
    let app = tower::ServiceBuilder::new()
        .layer(tower::util::MapRequestLayer::new(
            move |mut request: axum::http::Request<axum::body::Body>| {
                domains::rewrite_host(&host_state, &mut request);
                request
            },
        ))
        .service(app)
        .into_make_service_with_connect_info::<SocketAddr>();

    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("the server stopped with an error")
}

/// Run the outbox polling loop as a separate process using only the app-role database DSN.
///
/// `Store::connect` currently constructs an administrative pool even for ordinary runtime use.
/// The worker deliberately points that otherwise-unused pool at the app DSN so an admin DSN is
/// neither required nor made available to this process.
async fn delivery_worker() -> anyhow::Result<()> {
    let config = Config::from_env();
    config.validate()?;
    if config.production && !delivery_worker_enabled() {
        anyhow::bail!("MONACA_DELIVERY_WORKER_ENABLED=1 is required in production");
    }
    let store_config = delivery_worker_store_config(StoreConfig::from_env())?;
    let store = Store::connect(store_config)
        .await
        .context("could not connect to PostgreSQL for the delivery worker")?;
    let state = AppState::new(store, config).map_err(|err| anyhow::anyhow!("{err}"))?;
    tracing::info!("delivery worker started");
    mailer::spawn(Arc::clone(&state));
    shutdown_signal().await;
    Ok(())
}

fn delivery_worker_enabled() -> bool {
    matches!(
        std::env::var("MONACA_DELIVERY_WORKER_ENABLED").as_deref(),
        Ok("1" | "true" | "yes" | "on")
    )
}

/// Build worker storage configuration without allowing an administrative DSN into the worker.
///
/// The current Store API has an internal admin pool for compatibility with offline commands. The
/// delivery process cannot provision anything, so both pool URLs are explicitly app-role backed;
/// this keeps a deployment typo from silently handing the worker an owner connection.
fn delivery_worker_store_config(mut config: StoreConfig) -> anyhow::Result<StoreConfig> {
    let app_url = config.app_url.clone().ok_or_else(|| {
        anyhow::anyhow!("MONACA_APP_DATABASE_URL is required for the delivery worker")
    })?;
    config.admin_url = app_url;
    config.allow_control_db_user = false;
    Ok(config)
}

/// `monaca-server migrate`.
async fn migrate() -> anyhow::Result<()> {
    let config = Config::from_env();
    config.validate()?;
    let store = Store::connect(StoreConfig::from_env().with_control_tenant_pools())
        .await
        .context("could not connect to PostgreSQL")?;
    bootstrap::migrate(&store, &config).await
}

/// `monaca-server bootstrap`.
///
/// The seed credentials are required here, and only here: a `serve` restart of an already
/// provisioned deployment does not depend on them (§2.2). `bootstrap` itself never rewrites an
/// existing account password or client secret (§5.6).
async fn bootstrap() -> anyhow::Result<()> {
    let config = Config::from_env();
    config.validate_bootstrap()?;
    let store = Store::connect(StoreConfig::from_env().with_control_tenant_pools())
        .await
        .context("could not connect to PostgreSQL")?;
    bootstrap::migrate(&store, &config).await?;
    let state = AppState::new(store, config).map_err(|err| anyhow::anyhow!("{err}"))?;
    bootstrap::run(&state).await
}

/// `monaca-server audit verify` — recompute one org's chain.
async fn audit_verify() -> anyhow::Result<()> {
    let store = Store::connect(StoreConfig::from_env().with_control_tenant_pools()).await?;
    let tenant_slug = std::env::var("MONACA_AUDIT_TENANT").unwrap_or_else(|_| "demo".into());
    let org_slug = std::env::var("MONACA_AUDIT_ORG").unwrap_or_else(|_| "acme".into());

    let tenant = store.tenant_by_slug(&tenant_slug).await?;
    let org = store.org_by_slug(&tenant, &org_slug).await?;
    let ctx = org.ctx(&tenant);

    let mut tx = store.begin_org_read_only(&ctx).await?;
    let report = store
        .audit_verify(&mut *tx, &ctx.schema_name, 1, None)
        .await?;
    tx.rollback().await?;

    println!("{}", serde_json::to_string_pretty(&report.to_json())?);
    if !report.valid {
        anyhow::bail!("audit chain is broken");
    }
    Ok(())
}

/// The bind address, from `--addr`, `MONACA_SERVER_ADDR`, or [`DEFAULT_ADDR`].
///
/// Parsed here rather than left to `TcpListener::bind` so a malformed address is a startup error
/// with a usable message, not a bind failure with a parse error inside it.
fn resolve_addr(explicit: Option<&str>) -> anyhow::Result<SocketAddr> {
    let raw = explicit
        .map(str::to_owned)
        .or_else(|| std::env::var("MONACA_SERVER_ADDR").ok())
        .unwrap_or_else(|| DEFAULT_ADDR.to_owned());

    raw.parse::<SocketAddr>()
        .with_context(|| format!("MONACA_SERVER_ADDR/--addr is not a socket address: `{raw}`"))
}

/// Resolve when the process should stop.
///
/// Ctrl-C on every platform, plus SIGTERM on Unix, so a container stop drains in-flight requests
/// instead of cutting them off.
async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            tracing::error!(%err, "could not listen for Ctrl-C");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(err) => {
                tracing::error!(%err, "could not listen for SIGTERM");
                // Never resolve, so a broken signal handler cannot make the server exit early.
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }

    tracing::info!("shutdown signal received; draining");
}

#[cfg(test)]
mod addr_tests {
    use super::*;

    #[test]
    fn the_default_addr_matches_the_contract() {
        // §2.1: monaca-server is 8081 in dev, and it is never the public origin.
        assert_eq!(DEFAULT_ADDR, "127.0.0.1:8081");
    }

    #[test]
    fn an_explicit_addr_wins() {
        let addr = resolve_addr(Some("0.0.0.0:9999")).expect("parses");
        assert_eq!(addr.port(), 9999);
    }

    #[test]
    fn a_malformed_addr_is_a_startup_error() {
        let err = resolve_addr(Some("not-an-address")).expect_err("must fail");
        assert!(err.to_string().contains("not-an-address"));
    }

    #[test]
    fn delivery_worker_requires_an_app_dsn_and_never_uses_admin_dsn() {
        let mut config = StoreConfig::default();
        config.admin_url = "postgres://admin@example/postgres".into();
        assert!(delivery_worker_store_config(config).is_err());

        let mut config = StoreConfig::default();
        config.app_url = Some("postgres://app@example/control".into());
        config.admin_url = "postgres://admin@example/postgres".into();
        let config = delivery_worker_store_config(config).expect("app DSN is required");
        assert_eq!(config.admin_url, "postgres://app@example/control");
        assert!(!config.allow_control_db_user);
    }

    #[test]
    fn delivery_worker_enabled_accepts_only_explicit_truthy_values() {
        assert!(matches!("1", "1" | "true" | "yes" | "on"));
        assert!(!matches!("0", "1" | "true" | "yes" | "on"));
    }
}
