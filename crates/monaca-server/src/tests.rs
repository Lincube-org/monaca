//! Router tests — `docs/contracts/m0.md` §12 step 1.
//!
//! These drive a state-free router through `tower::ServiceExt::oneshot`, so no socket is bound and
//! no database is required. The protocol and management handlers need PostgreSQL and are covered
//! by `scripts/e2e/skeleton.ts` against a running server; what belongs here is the surface that
//! must answer before any dependency is reachable.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use tower::ServiceExt as _;

/// The two endpoints that need no state.
fn app() -> Router {
    Router::new()
        .route("/healthz", get(crate::routes::healthz))
        .route("/version", get(crate::routes::version))
}

/// Read a response body as JSON.
async fn json_body(response: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("the body is readable");
    serde_json::from_slice(&bytes).expect("the body is JSON")
}

/// `GET /healthz` answers `200 {"status":"ok"}` — §6.1 and §12 step 1.
#[tokio::test]
async fn healthz_answers_ok() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router responds");

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await,
        serde_json::json!({"status": "ok"})
    );
}

/// The gateway's `/healthz` adds a `service` member; the server's does not — §6.1 vs §9.
#[tokio::test]
async fn healthz_does_not_name_a_service() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router responds");

    let body = json_body(response).await;
    assert!(
        body.get("service").is_none(),
        "the server's healthz has no `service` member"
    );
    assert_eq!(
        body.as_object().expect("an object").len(),
        1,
        "only `status` is present"
    );
}

#[tokio::test]
async fn version_reports_the_binary() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/version")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router responds");

    assert_eq!(response.status(), StatusCode::OK);
    let body = json_body(response).await;
    assert_eq!(body["name"], "monaca-server");
    assert!(body["version"].as_str().expect("version").contains('.'));
}

/// An unrouted path is a 404, not a panic or a 500.
#[tokio::test]
async fn an_unknown_path_is_not_found() {
    let response = app()
        .oneshot(
            Request::builder()
                .uri("/nope")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("the router responds");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

/// The OpenAPI document describes both stage-0 endpoints — §10.1's codegen contract.
#[test]
fn the_openapi_document_covers_the_stage_0_routes() {
    let document = crate::routes::openapi_document();
    let json = document.to_json().expect("the document serializes");
    let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");

    let paths = value["paths"].as_object().expect("paths is an object");
    assert!(
        paths.contains_key("/healthz"),
        "the document must describe /healthz"
    );
    assert!(
        paths.contains_key("/readyz"),
        "the document must describe /readyz"
    );
    assert!(
        paths.contains_key("/version"),
        "the document must describe /version"
    );
    assert!(
        paths["/healthz"].get("get").is_some(),
        "/healthz must be a GET"
    );
    assert!(
        paths["/readyz"].get("get").is_some(),
        "/readyz must be a GET"
    );
    assert!(
        paths["/version"].get("get").is_some(),
        "/version must be a GET"
    );
}

/// The generated document is valid OpenAPI 3.x and names the service.
#[test]
fn the_openapi_document_has_the_expected_envelope() {
    let document = crate::routes::openapi_document();
    let value: serde_json::Value =
        serde_json::from_str(&document.to_json().expect("serializes")).expect("valid JSON");

    assert!(
        value["openapi"].as_str().expect("openapi").starts_with('3'),
        "expected an OpenAPI 3.x document, got {}",
        value["openapi"]
    );
    assert_eq!(value["info"]["title"], "Monaca");
    assert_eq!(value["info"]["version"], env!("CARGO_PKG_VERSION"));
}

/// The path overlay names the mounted management and protocol surface.
#[test]
fn the_openapi_document_covers_the_mounted_surface() {
    let value = crate::routes::openapi_value();
    let paths = value["paths"].as_object().expect("paths");
    for (path, method) in [
        ("/t/{tenant}/oauth2/token", "post"),
        ("/t/{tenant}/interaction/{iid}/password/forgot", "post"),
        ("/t/{tenant}/interaction/{iid}/sign-in/code/verify", "post"),
        ("/t/{tenant}/account", "patch"),
        ("/t/{tenant}/account/passkeys/{passkey}", "delete"),
        ("/t/{tenant}/connectors/{connector}/callback", "get"),
        ("/t/{tenant}/sso/{connector}/callback", "get"),
        ("/v1/accounts", "get"),
        ("/v1/accounts/{id}/roles/{role}", "post"),
        ("/v1/clients/{client}/secret", "post"),
        ("/v1/webhooks/{webhook}/deliveries", "get"),
        ("/metrics", "get"),
        ("/v1/rate-limits", "patch"),
    ] {
        assert!(
            paths.get(path).and_then(|item| item.get(method)).is_some(),
            "{method} {path} must be described"
        );
    }
    // `/internal/*` is deliberately not in the public document: the gateway never proxies it.
    assert!(
        !paths.keys().any(|path| path.starts_with("/internal/")),
        "internal routes must stay out of the public document"
    );
}

/// Both documented responses carry a schema, so the SDK generator has something to emit.
#[test]
fn the_documented_responses_have_schemas() {
    let document = crate::routes::openapi_document();
    let value: serde_json::Value =
        serde_json::from_str(&document.to_json().expect("serializes")).expect("valid JSON");

    for path in ["/healthz", "/readyz", "/version"] {
        let content = &value["paths"][path]["get"]["responses"]["200"]["content"];
        let media = content
            .as_object()
            .unwrap_or_else(|| panic!("{path} 200 must have content"));
        assert!(
            media.contains_key("application/json"),
            "{path} 200 must be application/json"
        );
    }

    let readyz_503 = &value["paths"]["/readyz"]["get"]["responses"]["503"]["content"];
    let readyz_503_media = readyz_503
        .as_object()
        .expect("/readyz 503 must have content");
    assert!(
        readyz_503_media.contains_key("application/json"),
        "/readyz 503 must be application/json"
    );
    assert!(
        value["components"]["schemas"]
            .get("ReadyResponse")
            .is_some(),
        "ReadyResponse schema must be registered"
    );
}

fn test_state(store: monaca_store::Store) -> std::sync::Arc<crate::state::AppState> {
    let mut config = crate::config::Config::from_env();
    config.production = false;
    config.kek_hex = "11".repeat(32);
    config.previous_kek_hex = None;
    crate::state::AppState::new(store, config).expect("app state")
}

#[tokio::test]
async fn readyz_answers_503_without_leaking_dsn_when_db_pool_is_closed() {
    let control = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://monaca_user:supersecretpass@127.0.0.1:1/monaca_control")
        .expect("lazy pool");
    let admin = control.clone();
    control.close().await;

    let store =
        monaca_store::Store::from_pools(control, admin, monaca_store::StoreConfig::default());
    let router = crate::routes::router(test_state(store));

    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("readable body");
    let raw = String::from_utf8_lossy(&bytes);
    assert!(
        !raw.contains("postgres://")
            && !raw.contains("supersecretpass")
            && !raw.contains("127.0.0.1")
            && !raw.contains("monaca_control"),
        "readyz body must never leak DSN details: {raw}"
    );
    let body: serde_json::Value = serde_json::from_slice(&bytes).expect("valid JSON");
    assert_eq!(
        body,
        serde_json::json!({"status": "unavailable", "db": "error"})
    );

    let post_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(post_response.status(), StatusCode::METHOD_NOT_ALLOWED);

    let healthz_response = router
        .oneshot(
            Request::builder()
                .uri("/healthz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(healthz_response.status(), StatusCode::OK);
    assert_eq!(
        json_body(healthz_response).await,
        serde_json::json!({"status": "ok"})
    );
}

#[test]
fn openapi_covers_signing_key_management_routes() {
    let value = crate::routes::openapi_value();
    let paths = value["paths"].as_object().expect("paths");
    for (path, method) in [
        ("/v1/signing-keys", "get"),
        ("/v1/signing-keys/rotate", "post"),
        ("/v1/signing-keys/{key}/retire", "post"),
        ("/v1/signing-keys/{key}", "delete"),
    ] {
        assert!(
            paths.get(path).and_then(|item| item.get(method)).is_some(),
            "{method} {path} must be in OpenAPI"
        );
    }
}

#[test]
fn client_id_from_assertion_extracts_sub_and_rejects_malformed() {
    use monaca_crypto::SigningKeyPair;
    use monaca_types::KeyId;

    let kp = SigningKeyPair::generate(KeyId::new()).expect("keypair");
    let jwt = kp
        .sign(
            "JWT",
            &serde_json::json!({
                "iss": "agt_01j00000000000000000000001",
                "sub": "agt_01j00000000000000000000001",
                "aud": "http://localhost:8080/t/demo/oauth2/token",
                "jti": "j-1",
                "iat": 100,
                "exp": 160,
            }),
        )
        .expect("signs");
    assert_eq!(
        crate::protocol::client_id_from_assertion(&jwt).expect("extracts sub"),
        "agt_01j00000000000000000000001"
    );

    let iss_only = kp
        .sign(
            "JWT",
            &serde_json::json!({
                "iss": "cli_fallback",
                "aud": "http://localhost:8080/t/demo/oauth2/token",
            }),
        )
        .expect("signs");
    assert_eq!(
        crate::protocol::client_id_from_assertion(&iss_only).expect("falls back to iss"),
        "cli_fallback"
    );

    assert!(crate::protocol::client_id_from_assertion("not-a-jwt").is_err());
    let empty_sub = kp
        .sign("JWT", &serde_json::json!({ "aud": "x" }))
        .expect("signs");
    assert!(crate::protocol::client_id_from_assertion(&empty_sub).is_err());
}

#[test]
fn session_row_idle_timeout_and_non_resurrection_logic() {
    let now = time::OffsetDateTime::now_utc();
    let base = monaca_store::SessionRow {
        id: uuid::Uuid::now_v7(),
        account_id: uuid::Uuid::now_v7(),
        client_id: None,
        issued_at: now - time::Duration::seconds(10),
        expires_at: now + time::Duration::seconds(3600),
        revoked_at: None,
        last_seen_at: now - time::Duration::seconds(5),
        idle_expires_at: now + time::Duration::seconds(5),
        user_agent: None,
    };

    assert!(base.is_active(now, 10));
    assert!(!base.is_idle_expired(now, 10));

    // Tighter idle timeout (3s vs 5s elapsed) immediately expires.
    assert!(!base.is_active(now, 3));
    assert!(base.is_idle_expired(now, 3));

    // Frozen idle_expires_at in the past cannot be resurrected by raising timeout to 3600s.
    let mut frozen = base.clone();
    frozen.idle_expires_at = now - time::Duration::seconds(1);
    assert!(!frozen.is_active(now, 3600));
    assert!(frozen.is_idle_expired(now, 3600));

    // Revoked session is neither active nor merely idle-expired.
    let mut revoked = base;
    revoked.revoked_at = Some(now - time::Duration::seconds(1));
    assert!(!revoked.is_active(now, 3600));
    assert!(!revoked.is_idle_expired(now, 3600));
}

async fn setup_db_env(
    prefix: &str,
) -> Option<(
    std::sync::Arc<crate::state::AppState>,
    monaca_store::TenantRow,
    monaca_store::OrgRow,
    monaca_store::AccountRow,
    String,
)> {
    use monaca_oidc::AccessTokenClaims;
    use monaca_types::{AccountId, OrgId, TypedId};

    let admin_url = std::env::var("MONACA_ADMIN_DATABASE_URL")
        .or_else(|_| std::env::var("DATABASE_URL"))
        .ok()?;
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let control_db = format!("test_{prefix}_{suffix}");
    let base = admin_url.split('?').next().unwrap_or(&admin_url);
    let url_prefix = base.rsplit_once('/').map(|(p, _)| p).unwrap_or(base);
    let control_url = format!("{url_prefix}/{control_db}");

    let admin_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("admin pool");
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {control_db}")))
        .execute(&admin_pool)
        .await
        .expect("create control db");

    let store_cfg = monaca_store::StoreConfig {
        control_url,
        admin_url,
        allow_control_db_user: true,
        allow_admin_pool: true,
        ..monaca_store::StoreConfig::default()
    };
    let store = monaca_store::Store::connect(store_cfg)
        .await
        .expect("connect store");
    monaca_store::apply_control(store.control())
        .await
        .expect("apply control");
    let cluster_id = store
        .ensure_cluster("default", b"", b"")
        .await
        .expect("cluster");
    let state = test_state(store);
    let slug = format!("{prefix}-{suffix}");
    let tenant = state
        .store
        .provision_tenant(&slug, &state.config.public_base_url, cluster_id)
        .await
        .expect("provision tenant");
    let org = state
        .store
        .provision_org(&tenant, "acme", OrgId::new(), true)
        .await
        .expect("provision org");

    let admin_id = AccountId::new();
    let admin = state
        .store
        .create_account(
            &tenant,
            admin_id,
            &format!("admin-{suffix}@example.test"),
            "Admin",
            None,
            true,
            None,
            None,
            None,
        )
        .await
        .expect("create admin");
    let mut tx = state
        .store
        .begin_org(&org.ctx(&tenant))
        .await
        .expect("org tx");
    state
        .store
        .org_member_add(&mut tx, admin_id, "owner")
        .await
        .expect("org member");
    tx.commit().await.expect("commit org member");

    let key = state.signing_key(&tenant).await.expect("signing key");
    let now = state.now().unix_timestamp();
    let admin_token = key
        .sign(
            "at+jwt",
            &AccessTokenClaims {
                iss: tenant.issuer.clone(),
                sub: admin.account_id().to_typed_string(),
                aud: state.config.management_audience(),
                tid: tenant.tenant_id().to_typed_string(),
                org: org.org_id().to_typed_string(),
                scope: vec!["monaca:admin".into()],
                jti: uuid::Uuid::now_v7().to_string(),
                iat: now,
                exp: now + 900,
                act: None,
                grant_id: None,
                cnf: None,
                sid: None,
            }
            .to_json(),
        )
        .expect("sign admin token");

    Some((state, tenant, org, admin, admin_token))
}

#[tokio::test]
async fn last_active_tenant_admin_cannot_be_disabled_or_deleted() {
    use monaca_types::TypedId;

    let Some((state, tenant, _org, admin, admin_token)) = setup_db_env("lastadmin").await else {
        return;
    };
    let router = crate::routes::router(state.clone());
    let account_id = admin.account_id();
    let response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri(format!("/v1/accounts/{}", account_id.to_typed_string()))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"state":"disabled"}"#))
                .expect("request"),
        )
        .await
        .expect("router response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        state
            .store
            .account_by_id(&tenant, account_id)
            .await
            .expect("read account")
            .expect("account exists")
            .state,
        "active"
    );

    assert!(matches!(
        state.store.delete_account(&tenant, account_id, None).await,
        Err(monaca_store::StoreError::LastTenantAdmin)
    ));
    assert_eq!(
        state
            .store
            .account_by_id(&tenant, account_id)
            .await
            .expect("read account after refused deletion")
            .expect("account remains")
            .state,
        "active"
    );
    let second_admin_id = monaca_types::AccountId::new();
    state
        .store
        .create_account(
            &tenant,
            second_admin_id,
            "second-admin@example.test",
            "Second admin",
            None,
            true,
            None,
            None,
            None,
        )
        .await
        .expect("create second tenant administrator");
    let event_for = |subject: monaca_types::AccountId| monaca_audit::AuditEvent {
        id: monaca_types::EventId::new(),
        at: state.now(),
        action: "account.suspended".into(),
        actor_chain: vec![monaca_audit::AuditActor::tenant(tenant.tenant_id())],
        subject: monaca_audit::AuditSubject {
            subject_type: monaca_audit::AuditActorType::Account,
            id: Some(subject.to_typed_string()),
        },
        decision: monaca_audit::AuditDecision::Allow,
        grant_id: None,
        jti: None,
        payload: serde_json::json!({}),
    };
    let first_event = event_for(account_id);
    let second_event = event_for(second_admin_id);
    let (first, second) = tokio::join!(
        state
            .store
            .set_account_state_audited(&tenant, account_id, "disabled", true, &first_event),
        state.store.set_account_state_audited(
            &tenant,
            second_admin_id,
            "disabled",
            true,
            &second_event,
        )
    );
    match (first, second) {
        (Ok(true), Err(monaca_store::StoreError::LastTenantAdmin))
        | (Err(monaca_store::StoreError::LastTenantAdmin), Ok(true)) => {}
        (first, second) => {
            panic!("unexpected simultaneous admin suspensions: {first:?}, {second:?}")
        }
    }
    assert_eq!(state.store.count_tenant_admins(&tenant).await.unwrap(), 1);
}

#[tokio::test]
async fn totp_time_step_is_consumed_once_atomically() {
    let Some((state, tenant, _org, admin, _admin_token)) = setup_db_env("totpreplay").await else {
        return;
    };
    state
        .store
        .set_totp_secret(&tenant, admin.account_id(), b"sealed")
        .await
        .expect("store TOTP credential");

    assert!(
        state
            .store
            .consume_totp_step(&tenant, admin.account_id(), 123, state.now())
            .await
            .expect("consume first TOTP step")
    );
    assert!(
        !state
            .store
            .consume_totp_step(&tenant, admin.account_id(), 123, state.now())
            .await
            .expect("reject replayed TOTP step")
    );
    assert!(
        !state
            .store
            .consume_totp_step(&tenant, admin.account_id(), 122, state.now())
            .await
            .expect("reject older TOTP step")
    );
    assert!(
        state
            .store
            .consume_totp_step(&tenant, admin.account_id(), 124, state.now())
            .await
            .expect("accept next TOTP step")
    );
}

#[tokio::test]
async fn audit_verification_walks_across_multiple_pages() {
    use monaca_audit::{AuditActor, AuditActorType, AuditDecision, AuditEvent, AuditSubject};
    use monaca_types::{EventId, TypedId};

    let Some((state, tenant, org, admin, _admin_token)) = setup_db_env("auditpages").await else {
        return;
    };
    let ctx = org.ctx(&tenant);
    let mut tx = state
        .store
        .begin_org(&ctx)
        .await
        .expect("organization transaction");
    for index in 0..130 {
        let event = AuditEvent {
            id: EventId::new(),
            at: state.now(),
            action: "audit.page_test".into(),
            actor_chain: vec![AuditActor::account(admin.account_id())],
            subject: AuditSubject {
                subject_type: AuditActorType::Account,
                id: Some(admin.account_id().to_typed_string()),
            },
            decision: AuditDecision::Allow,
            grant_id: None,
            jti: None,
            payload: serde_json::json!({ "index": index }),
        };
        state
            .store
            .audit_append(&mut tx, &ctx.schema_name, &event)
            .await
            .expect("append audit event");
    }
    tx.commit().await.expect("commit audit events");

    let mut tx = state
        .store
        .begin_org_read_only(&ctx)
        .await
        .expect("read-only verification transaction");
    let report = state
        .store
        .audit_verify(&mut tx, &ctx.schema_name, 1, None)
        .await
        .expect("verify paged chain");
    tx.rollback().await.expect("finish verification");
    assert!(report.valid, "{report:?}");
    assert_eq!(report.checked, 130);

    let mut tx = state
        .store
        .begin_org_read_only(&ctx)
        .await
        .expect("read-only suffix verification transaction");
    let suffix = state
        .store
        .audit_verify(&mut tx, &ctx.schema_name, 65, None)
        .await
        .expect("verify a valid audit suffix");
    tx.rollback().await.expect("finish suffix verification");
    assert!(suffix.valid, "{suffix:?}");
    assert_eq!(suffix.checked, 66);
}

#[tokio::test]
async fn account_merge_refusal_leaves_every_organization_unchanged() {
    use monaca_types::{AccountId, TypedId};

    let Some((state, tenant, org, _admin, admin_token)) = setup_db_env("mergerefusal").await else {
        return;
    };
    let survivor_id = AccountId::new();
    let absorbed_id = AccountId::new();
    let survivor = state
        .store
        .create_account(
            &tenant,
            survivor_id,
            "survivor@example.test",
            "Survivor",
            None,
            false,
            None,
            None,
            None,
        )
        .await
        .expect("survivor account");
    let absorbed = state
        .store
        .create_account(
            &tenant,
            absorbed_id,
            "absorbed@example.test",
            "Absorbed",
            None,
            false,
            None,
            None,
            None,
        )
        .await
        .expect("absorbed account");
    state
        .store
        .set_tenant_admin(&tenant, absorbed_id, true)
        .await
        .expect("promote absorbed account");
    let mut tx = state
        .store
        .begin_org(&org.ctx(&tenant))
        .await
        .expect("organization transaction");
    state
        .store
        .org_member_add(&mut tx, survivor_id, "member")
        .await
        .expect("survivor membership");
    state
        .store
        .org_member_add(&mut tx, absorbed_id, "member")
        .await
        .expect("absorbed membership");
    tx.commit().await.expect("commit memberships");

    let response = crate::routes::router(state.clone())
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!(
                    "/v1/accounts/{}/merge",
                    survivor.account_id().to_typed_string()
                ))
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "absorbed": absorbed.account_id().to_typed_string() })
                        .to_string(),
                ))
                .expect("merge request"),
        )
        .await
        .expect("router response");
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);

    let mut tx = state
        .store
        .begin_org(&org.ctx(&tenant))
        .await
        .expect("organization transaction after refusal");
    assert_eq!(
        state
            .store
            .org_member_role(&mut tx, survivor_id)
            .await
            .expect("survivor membership after refusal")
            .as_deref(),
        Some("member")
    );
    assert_eq!(
        state
            .store
            .org_member_role(&mut tx, absorbed_id)
            .await
            .expect("absorbed membership after refusal")
            .as_deref(),
        Some("member")
    );
    tx.rollback().await.expect("finish read transaction");
    assert!(
        state
            .store
            .account_by_id(&tenant, absorbed_id)
            .await
            .expect("absorbed account after refusal")
            .is_some()
    );
}

#[tokio::test]
async fn organization_roles_cannot_read_or_write_tenant_account_tables() {
    use monaca_types::{AgentId, OrgId};

    let Some((state, tenant, org, admin, _admin_token)) = setup_db_env("orgisolation").await else {
        return;
    };

    let mut tx = state
        .store
        .begin_org(&org.ctx(&tenant))
        .await
        .expect("organization transaction");
    let has_sensitive_access: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
              FROM unnest(ARRAY[
                  'tenant.accounts',
                  'tenant.account_identifiers',
                  'tenant.credentials',
                  'tenant.sessions',
                  'tenant._migrations',
                  'tenant.module_migrations',
                  'tenant.organizations',
                  'tenant.revocation_log'
              ]::text[]) AS table_names(table_name)
              CROSS JOIN unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']::text[])
                  AS permission_names(privilege_name)
             WHERE has_table_privilege(current_user, table_name, privilege_name)
        )",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("organization-role table privileges");
    assert!(!has_sensitive_access);

    let agent_directory_privileges: (bool, bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege(current_user, 'tenant.agent_directory', 'SELECT'),
                has_table_privilege(current_user, 'tenant.agent_directory', 'INSERT'),
                has_table_privilege(current_user, 'tenant.agent_directory', 'UPDATE'),
                has_table_privilege(current_user, 'tenant.agent_directory', 'DELETE')",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("organization-role directory privileges");
    assert_eq!(agent_directory_privileges, (false, false, false, false));

    let can_publish_org_functions: (bool, bool) = sqlx::query_as(
        "SELECT has_function_privilege(
                    current_user, 'tenant.register_org_agent(uuid)', 'EXECUTE'),
                has_function_privilege(
                    current_user, 'tenant.publish_org_revocation(text,uuid)', 'EXECUTE')",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("organization-role function privileges");
    assert_eq!(can_publish_org_functions, (true, true));

    let members = state
        .store
        .org_members(&mut *tx)
        .await
        .expect("organization role can read its own members");
    tx.rollback().await.expect("end organization transaction");

    assert_eq!(members, vec![(admin.id, "owner".to_owned())]);
    let emails = state
        .store
        .account_emails(&tenant, &[admin.id])
        .await
        .expect("tenant account addresses");
    assert_eq!(
        emails.get(&admin.id).map(String::as_str),
        Some(admin.primary_email.as_str())
    );

    let agent_id = AgentId::new();
    state
        .store
        .create_agent(
            &org.ctx(&tenant),
            agent_id,
            "org-isolation-agent",
            "",
            admin.account_id(),
        )
        .await
        .expect("agent in the first organization");
    let other_org = state
        .store
        .provision_org(&tenant, "other", OrgId::new(), false)
        .await
        .expect("second organization");
    let mut other_tx = state
        .store
        .begin_org(&other_org.ctx(&tenant))
        .await
        .expect("second organization transaction");
    let cross_org_registration = sqlx::query("SELECT tenant.register_org_agent($1)")
        .bind(agent_id.uuid())
        .execute(&mut *other_tx)
        .await;
    assert!(cross_org_registration.is_err());
    other_tx
        .rollback()
        .await
        .expect("end second organization transaction");
}

#[tokio::test]
async fn public_metadata_client_cannot_mint_or_use_a_management_token() {
    use monaca_oidc::AccessTokenClaims;
    use monaca_types::{ClientId, TypedId};

    let Some((state, tenant, org, _admin, _admin_token)) = setup_db_env("metadataadmin").await
    else {
        return;
    };
    let router = crate::routes::router(state.clone());
    let client_id = "https://attacker.example/client.json";
    let client = state
        .store
        .materialize_metadata_client(
            &tenant,
            client_id,
            "Attacker metadata client",
            &[],
            &["monaca:admin".into()],
        )
        .await
        .expect("simulate a legacy metadata row with a privileged scope");
    assert!(client.is_third_party);

    let token_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/oauth2/token", tenant.slug))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(
                    "grant_type=client_credentials&client_id=https%3A%2F%2Fattacker.example%2Fclient.json",
                ))
                .expect("request"),
        )
        .await
        .expect("response");
    assert_ne!(token_response.status(), StatusCode::OK);

    let key = state.signing_key(&tenant).await.expect("signing key");
    let now = state.now().unix_timestamp();
    let token = key
        .sign(
            "at+jwt",
            &AccessTokenClaims {
                iss: tenant.issuer.clone(),
                sub: ClientId::from_uuid(client.id).to_typed_string(),
                aud: state.config.management_audience(),
                tid: tenant.tenant_id().to_typed_string(),
                org: org.org_id().to_typed_string(),
                scope: vec!["monaca:admin".into()],
                jti: uuid::Uuid::now_v7().to_string(),
                iat: now,
                exp: now + 300,
                act: None,
                grant_id: None,
                cnf: None,
                sid: None,
            }
            .to_json(),
        )
        .expect("sign management token");
    let management_response = router
        .oneshot(
            Request::builder()
                .uri("/v1/clients")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    assert_eq!(management_response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn r1_06_signing_key_rotation_overlap_retire_and_multi_instance_cache() {
    use monaca_types::TypedId as _;

    let Some((state, tenant, _org, _admin, admin_token)) = setup_db_env("f15").await else {
        return;
    };
    let router = crate::routes::router(state.clone());

    // 1. List initial key and confirm no private key material leaks.
    let list_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signing-keys")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(list_res.status(), StatusCode::OK);
    let list_bytes = axum::body::to_bytes(list_res.into_body(), 64 * 1024)
        .await
        .expect("bytes");
    let list_raw = String::from_utf8_lossy(&list_bytes);
    assert!(!list_raw.contains("\"d\":") && !list_raw.contains("PRIVATE KEY"));
    let list_json: serde_json::Value = serde_json::from_slice(&list_bytes).expect("json");
    let items = list_json["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["state"], "active");
    let first_id = items[0]["id"].as_str().expect("id").to_owned();
    let first_kid = items[0]["kid"].as_str().expect("kid").to_owned();

    // Pre-warm a second instance's cache with the initial key before rotation.
    let state2 = test_state(state.store.separate_tenant_cache(2, 16));
    let active2_before = state2
        .signing_key(&tenant)
        .await
        .expect("state2 key before");
    assert_eq!(active2_before.kid_string(), first_kid);

    // 2. Reject invalid negative overlap_secs.
    let bad_rot = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signing-keys/rotate")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"overlap_secs":-1}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(bad_rot.status(), StatusCode::BAD_REQUEST);

    // 3. Rotate with 60s overlap.
    let rot_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signing-keys/rotate")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"overlap_secs":60}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(rot_res.status(), StatusCode::OK);
    let rot_json = json_body(rot_res).await;
    let second_kid = rot_json["kid"].as_str().expect("new kid").to_owned();
    assert_ne!(second_kid, first_kid);
    assert_eq!(rot_json["previous_kid"], first_kid);

    // JWKS contains both active and retiring key during overlap.
    let jwks = state.jwks(&tenant).await.expect("jwks");
    assert_eq!(jwks.len(), 2);

    // Multi-instance cache check: second AppState seeded with old key detects DB rotation.
    let active2 = state2.signing_key(&tenant).await.expect("state2 key");
    assert_eq!(active2.kid_string(), second_kid);

    // Active key cannot be retired (409).
    let active_retire = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/signing-keys/{second_kid}/retire"))
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(active_retire.status(), StatusCode::CONFLICT);

    // Unknown key returns 404.
    let missing_retire = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signing-keys/key_missing/retire")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(missing_retire.status(), StatusCode::NOT_FOUND);

    // Retire previous key by typed id.
    let retire_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/signing-keys/{first_id}/retire"))
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(retire_res.status(), StatusCode::OK);
    let retire_json = json_body(retire_res).await;
    assert_eq!(retire_json["state"], "retired");
    assert_eq!(state.jwks(&tenant).await.expect("jwks").len(), 1);

    // Token signed by the retired first key is now rejected 401.
    let stale_call = router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/signing-keys")
                .header("authorization", format!("Bearer {admin_token}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(stale_call.status(), StatusCode::UNAUTHORIZED);

    // Mint a fresh admin token under the new active key for subsequent calls.
    let active_key = state.signing_key(&tenant).await.expect("active key");
    let now = state.now().unix_timestamp();
    let admin_token2 = active_key
        .sign(
            "at+jwt",
            &monaca_oidc::AccessTokenClaims {
                iss: tenant.issuer.clone(),
                sub: _admin.account_id().to_typed_string(),
                aud: state.config.management_audience(),
                tid: tenant.tenant_id().to_typed_string(),
                org: _org.org_id().to_typed_string(),
                scope: vec!["monaca:admin".into()],
                jti: uuid::Uuid::now_v7().to_string(),
                iat: now,
                exp: now + 900,
                act: None,
                grant_id: None,
                cnf: None,
                sid: None,
            }
            .to_json(),
        )
        .expect("sign admin token 2");

    // Rotate with overlap_secs=0 (immediate retirement, satisfies retired_at > created_at) and
    // verify DELETE /v1/signing-keys/{key} on a retiring key.
    let rot0 = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signing-keys/rotate")
                .header("authorization", format!("Bearer {admin_token2}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"overlap_secs":0}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(rot0.status(), StatusCode::OK);
    assert_eq!(state.jwks(&tenant).await.expect("jwks").len(), 1);

    // Rotate with overlap and retire via DELETE (admin_token2 was signed by second_kid, which was
    // immediately retired by rot0, so mint admin_token3 under the active key).
    let active_key3 = state.signing_key(&tenant).await.expect("active key 3");
    let admin_token3 = active_key3
        .sign(
            "at+jwt",
            &monaca_oidc::AccessTokenClaims {
                iss: tenant.issuer.clone(),
                sub: _admin.account_id().to_typed_string(),
                aud: state.config.management_audience(),
                tid: tenant.tenant_id().to_typed_string(),
                org: _org.org_id().to_typed_string(),
                scope: vec!["monaca:admin".into()],
                jti: uuid::Uuid::now_v7().to_string(),
                iat: now,
                exp: now + 900,
                act: None,
                grant_id: None,
                cnf: None,
                sid: None,
            }
            .to_json(),
        )
        .expect("sign admin token 3");

    let rot_del = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/signing-keys/rotate")
                .header("authorization", format!("Bearer {admin_token3}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"overlap_secs":60}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    let rot_del_json = json_body(rot_del).await;
    let prev_to_delete = rot_del_json["previous_kid"].as_str().expect("prev");
    let del_res = router
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/v1/signing-keys/{prev_to_delete}"))
                .header("authorization", format!("Bearer {admin_token3}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(del_res.status(), StatusCode::NO_CONTENT);
    assert_eq!(state.jwks(&tenant).await.expect("jwks").len(), 1);
}

#[tokio::test]
async fn r2_01_session_idle_timeout_sliding_renewal_and_non_resurrection() {
    let Some((state, tenant, _org, admin, admin_token)) = setup_db_env("f18").await else {
        return;
    };
    let router = crate::routes::router(state.clone());

    // 1. Reject invalid bounds (0, -10, 99999999).
    for bad in [0, -10, 99_999_999] {
        let res = router
            .clone()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/v1/sign-in-experience")
                    .header("authorization", format!("Bearer {admin_token}"))
                    .header("content-type", "application/json")
                    .body(Body::from(format!(
                        r#"{{"session_idle_timeout_secs":{bad}}}"#
                    )))
                    .expect("req"),
            )
            .await
            .expect("resp");
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    }

    // 2. Set idle timeout to 3s.
    let patch_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/sign-in-experience")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"session_idle_timeout_secs":3}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(patch_res.status(), StatusCode::OK);
    let patch_json = json_body(patch_res).await;
    assert_eq!(patch_json["session_idle_timeout_secs"], 3);

    // Public sign-in-experience also exposes session_idle_timeout_secs.
    let pub_res = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/sign-in-experience", tenant.slug))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(pub_res.status(), StatusCode::OK);
    assert_eq!(json_body(pub_res).await["session_idle_timeout_secs"], 3);

    // 3. Insert an active session 2s old (within 3s window) with abs expiry 5s ahead.
    let now = state.now();
    let ses_id = uuid::Uuid::now_v7();
    let abs_exp = now + time::Duration::seconds(5);
    state
        .store
        .insert_session(
            &tenant,
            ses_id,
            admin.id,
            None,
            now - time::Duration::seconds(2),
            abs_exp,
            3,
            Some("test-agent"),
            None,
        )
        .await
        .expect("insert session");

    // GET /t/{tenant}/account succeeds and slides last_seen_at / idle_expires_at (capped at abs_exp).
    let acct_ok = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/account", tenant.slug))
                .header("cookie", format!("monaca_session={ses_id}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(acct_ok.status(), StatusCode::OK);
    let slid = state
        .store
        .session_by_id(&tenant, ses_id)
        .await
        .expect("query")
        .expect("row");
    assert!(slid.last_seen_at >= now - time::Duration::seconds(1));
    assert!(slid.idle_expires_at <= abs_exp);

    // 4. Insert a second session already idle-expired (last_seen_at = now - 5s, idle_expires_at = now - 2s).
    let dead_id = uuid::Uuid::now_v7();
    state
        .store
        .insert_session(
            &tenant,
            dead_id,
            admin.id,
            None,
            now - time::Duration::seconds(5),
            now + time::Duration::seconds(3600),
            3,
            Some("test-agent"),
            None,
        )
        .await
        .expect("insert dead session");

    let acct_dead = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/account", tenant.slug))
                .header("cookie", format!("monaca_session={dead_id}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(acct_dead.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !state
            .store
            .session_is_active(&tenant, dead_id)
            .await
            .expect("active check")
    );

    // 5. Non-resurrection: raise session_idle_timeout_secs to 3600; dead_id stays dead!
    let raise_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/sign-in-experience")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"{"session_idle_timeout_secs":3600}"#))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(raise_res.status(), StatusCode::OK);

    let acct_still_dead = router
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/account", tenant.slug))
                .header("cookie", format!("monaca_session={dead_id}"))
                .body(Body::empty())
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(acct_still_dead.status(), StatusCode::UNAUTHORIZED);
    assert!(
        !state
            .store
            .session_is_active(&tenant, dead_id)
            .await
            .expect("active check")
    );
}

#[tokio::test]
async fn f19_client_assertion_without_client_id_and_jti_replay_rejected() {
    use monaca_crypto::SigningKeyPair;
    use monaca_types::{AgentId, GrantId, KeyId, TypedId};

    let Some((state, tenant, org, admin, _admin_token)) = setup_db_env("f19").await else {
        return;
    };
    let router = crate::routes::router(state.clone());

    let org_ctx = org.ctx(&tenant);
    let agent_id = AgentId::new();
    let _agent = state
        .store
        .create_agent(&org_ctx, agent_id, "test-agent", "desc", admin.account_id())
        .await
        .expect("agent");

    let agent_kp = SigningKeyPair::generate(KeyId::new()).expect("agent key");
    let mut tx = state.store.begin_org(&org_ctx).await.expect("org tx");
    state
        .store
        .insert_agent_key(
            &mut tx,
            uuid::Uuid::now_v7(),
            agent_id,
            agent_kp.public_jwk(),
            &agent_kp.kid_string(),
            "fp-1",
        )
        .await
        .expect("agent key insert");
    let grant_id = GrantId::new();
    let resource = "https://mcp.example.test/tools";
    state
        .store
        .create_grant(
            &mut tx,
            grant_id,
            agent_id,
            admin.account_id(),
            &["tools:read".to_owned()],
            resource,
            &serde_json::json!({}),
            None,
            admin.id,
        )
        .await
        .expect("grant");
    tx.commit().await.expect("commit");

    let now = state.now().unix_timestamp();
    let token_endpoint = state.config.token_endpoint(&tenant.slug);
    let assertion = agent_kp
        .sign(
            "JWT",
            &serde_json::json!({
                "iss": agent_id.to_typed_string(),
                "sub": agent_id.to_typed_string(),
                "aud": token_endpoint,
                "jti": "single-use-jti-1",
                "iat": now,
                "exp": now + 60,
            }),
        )
        .expect("sign assertion");

    let form_body = format!(
        "grant_type=client_credentials&client_assertion_type={}&client_assertion={}&authorization_details={}&scope=tools%3Aread&resource={}",
        "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer",
        assertion,
        "%5B%7B%22type%22%3A%22monaca_grant%22%2C%22grant_id%22%3A%22".to_owned()
            + &grant_id.to_typed_string()
            + "%22%7D%5D",
        "https%3A%2F%2Fmcp.example.test%2Ftools",
    );

    // First use (without form client_id!) succeeds 200.
    let ok_res = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/oauth2/token", tenant.slug))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body.clone()))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(ok_res.status(), StatusCode::OK);
    let ok_json = json_body(ok_res).await;
    assert_eq!(ok_json["token_type"], "Bearer");
    assert!(ok_json["access_token"].as_str().is_some());

    // Replay with the same jti fails 401 invalid_client + WWW-Authenticate.
    let replay_res = router
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/oauth2/token", tenant.slug))
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(form_body))
                .expect("req"),
        )
        .await
        .expect("resp");
    assert_eq!(replay_res.status(), StatusCode::UNAUTHORIZED);
    assert!(replay_res.headers().get("www-authenticate").is_some());
    assert_eq!(json_body(replay_res).await["error"], "invalid_client");
}

#[tokio::test]
async fn readyz_answers_200_when_database_is_reachable() {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        return;
    };
    let pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(2)
        .connect(&url)
        .await
        .expect("DATABASE_URL must be reachable in CI test job");
    let store =
        monaca_store::Store::from_pools(pool.clone(), pool, monaca_store::StoreConfig::default());
    let router = crate::routes::router(test_state(store));

    let response = router
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        json_body(response).await,
        serde_json::json!({"status": "ready", "db": "ok"})
    );
}

/// R3-01 / ADR-0007: a SCIM Groups round trip must preserve membership on the list path, and a
/// key without an organisation must be refused rather than silently choosing one.
///
/// The first assertion is the important one: creating a group with a member and then listing it
/// used to render `members: []`, which makes every IdP reconciliation sweep believe the group is
/// empty. The negative assertion proves the org binding is enforced, not merely documented.
#[tokio::test]
async fn r3_01_scim_groups_round_trip_members_and_unbound_key_refusal() {
    use monaca_types::TypedId as _;

    let Some((state, tenant, org, admin, admin_token)) = setup_db_env("scimgrp").await else {
        return;
    };
    let router = crate::routes::router(state.clone());
    let account_id = admin.account_id().to_typed_string();
    let org_id = org.org_id().to_typed_string();

    let create_key = |name: &str, org: Option<String>| {
        // `monaca:admin` is universal for a signed-in tenant administrator, so the key's scope
        // ceiling is valid without needing a per-tenant role that the scratch tenant never seeds.
        let mut body = serde_json::json!({
            "name": name,
            "scopes": ["monaca:admin"],
            "access": "full",
        });
        if let Some(org) = org {
            body["org"] = serde_json::Value::String(org);
        }
        body.to_string()
    };

    let bound_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(create_key("scim-groups", Some(org_id.clone()))))
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(bound_response.status(), StatusCode::CREATED);
    let bound_body = json_body(bound_response).await;
    let bound_key = bound_body["key"]
        .as_str()
        .expect("the one-time credential is named `key`")
        .to_owned();

    let group_body = serde_json::json!({
        "displayName": "Engineering",
        "members": [{ "value": account_id }]
    })
    .to_string();
    let create_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .header("content-type", "application/scim+json")
                .body(Body::from(group_body))
                .expect("request"),
        )
        .await
        .expect("router responds");
    let create_status = create_response.status();
    let created = json_body(create_response).await;
    assert_eq!(create_status, StatusCode::CREATED, "body = {created}");
    assert_eq!(created["members"][0]["value"], account_id);
    assert!(
        created["members"][0].get("display").is_none(),
        "an empty display name must be omitted, not serialized as a blank field"
    );
    let group_id = created["id"].as_str().expect("group id").to_owned();

    let list_response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(list_response.status(), StatusCode::OK);
    let list = json_body(list_response).await;
    assert_eq!(list["totalResults"], 1);
    let listed = list["Resources"]
        .as_array()
        .expect("Resources is an array")
        .iter()
        .find(|group| group["id"] == group_id)
        .expect("the created group is listed");
    assert_eq!(
        listed["members"][0]["value"], account_id,
        "the list response must carry membership, or an IdP sees every group as empty"
    );

    let unbound_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/api-keys")
                .header("authorization", format!("Bearer {admin_token}"))
                .header("content-type", "application/json")
                .body(Body::from(create_key("scim-groups-unbound", None)))
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(unbound_response.status(), StatusCode::CREATED);
    let unbound_body = json_body(unbound_response).await;
    let unbound_key = unbound_body["key"].as_str().expect("key").to_owned();

    let refused = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {unbound_key}"))
                .header("content-type", "application/scim+json")
                .body(Body::from(r#"{"displayName":"Wrong org"}"#))
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let refusal = json_body(refused).await;
    assert!(
        refusal["detail"]
            .as_str()
            .unwrap_or_default()
            .contains("not bound to an organisation"),
        "the refusal must say why, got {refusal}"
    );

    let delete_response = router
        .clone()
        .oneshot(
            Request::builder()
                .method("DELETE")
                .uri(format!("/t/{}/scim/v2/Groups/{group_id}", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(delete_response.status(), StatusCode::NO_CONTENT);

    let empty_response = router
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    let empty = json_body(empty_response).await;
    assert_eq!(empty["totalResults"], 0);
    assert_eq!(empty["Resources"].as_array().map(Vec::len), Some(0));

    // A stale member id must refuse the whole create. Otherwise the group is committed and the
    // IdP's retry gets a 409 for a group it cannot complete, requiring manual repair.
    let missing_member = monaca_types::AccountId::new().to_typed_string();
    let partial = router
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .header("content-type", "application/scim+json")
                .body(Body::from(
                    serde_json::json!({
                        "displayName": "Partial",
                        "members": [{ "value": missing_member }]
                    })
                    .to_string(),
                ))
                .expect("request"),
        )
        .await
        .expect("router responds");
    assert_eq!(partial.status(), StatusCode::BAD_REQUEST);
    let after_partial = router
        .oneshot(
            Request::builder()
                .uri(format!("/t/{}/scim/v2/Groups", tenant.slug))
                .header("authorization", format!("Bearer {bound_key}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("router responds");
    let after_partial = json_body(after_partial).await;
    assert_eq!(
        after_partial["totalResults"], 0,
        "a rejected member must roll back the group creation, got {after_partial}"
    );
}

/// Retention must remove expired/terminal data while preserving live security and delivery state.
#[tokio::test]
async fn retention_prunes_old_import_reports_and_keeps_recent_idempotency() {
    let Some((state, tenant, _, _, _)) = setup_db_env("retention").await else {
        return;
    };
    let pool = state
        .store
        .tenant_pool(&tenant.db_name)
        .await
        .expect("pool");
    sqlx::raw_sql(
        "INSERT INTO tenant.verification_codes
             (id, purpose, identifier, code_hash, expires_at, consumed_at)
         VALUES
             (gen_random_uuid(), 'sign_in', 'expired', 'hash', now() - interval '2 hours', NULL),
             (gen_random_uuid(), 'sign_in', 'consumed', 'hash', now() - interval '2 hours', now()),
             (gen_random_uuid(), 'sign_in', 'live', 'hash', now() + interval '1 hour', NULL),
             (gen_random_uuid(), 'sign_in', 'grace', 'hash', now() - interval '10 minutes', NULL);
         INSERT INTO tenant.rate_limit_counters (bucket_key, window_start, count)
         VALUES ('old', now() - interval '3 days', 1), ('live', now(), 1);
         INSERT INTO tenant.revoked_access_tokens (jti, expires_at)
         VALUES (gen_random_uuid(), now() - interval '2 hours'),
                (gen_random_uuid(), now() + interval '1 hour');
         INSERT INTO tenant.outbox
             (id, topic, payload, created_at, published_at, attempts, next_attempt_at)
         VALUES
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"delivered\"}',
              now() - interval '40 days', now() - interval '40 days', 1, NULL),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"exhausted\"}',
              now() - interval '40 days', NULL, 5, NULL),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"pending\"}',
              now() - interval '40 days', NULL, 0, NULL),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"retrying\"}',
              now() - interval '40 days', NULL, 2, now() + interval '1 hour'),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"recently_delivered\"}',
              now() - interval '40 days', now(), 1, NULL),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"expired_code\",\"expires_at\":0}',
              now() - interval '40 days', NULL, 0, NULL),
             (gen_random_uuid(), 'mail.verification', '{\"case\":\"malformed_expiry\",\"expires_at\":\"invalid\"}',
              now() - interval '40 days', NULL, 0, NULL);
         INSERT INTO tenant.webhooks (id, url, secret_enc)
         VALUES ('00000000-0000-0000-0000-000000000001', 'https://example.com/hook', ''::bytea);
         INSERT INTO tenant.webhook_deliveries
             (id, webhook_id, event, success, attempts, idempotency_key, created_at,
              dead_lettered_at, replayed_at)
         VALUES
             (gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'test', true,
              1, 'delivered', now() - interval '40 days', NULL, NULL),
             (gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'test', false,
              3, 'old_dead_letter', now() - interval '40 days', now() - interval '40 days', NULL),
             (gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'test', false,
              3, 'recent_replay', now() - interval '40 days', now() - interval '40 days', now()),
             (gen_random_uuid(), '00000000-0000-0000-0000-000000000001', 'test', false,
              3, 'recent_dead_letter', now() - interval '40 days', now(), NULL);
         INSERT INTO tenant.import_jobs (id, idempotency_key, digest, report, created_at)
         VALUES (gen_random_uuid(), 'old-import', repeat('a', 64), '{}', now() - interval '400 days'),
                (gen_random_uuid(), 'recent-import', repeat('b', 64), '{}', now() - interval '30 days');",
    )
    .execute(&pool)
    .await
    .expect("seed retention cases");

    let removed = state
        .store
        .prune_tenant_state(&tenant, 30, 5)
        .await
        .expect("prune");
    assert_eq!(removed, 10);
    let codes: Vec<(String,)> =
        sqlx::query_as("SELECT identifier FROM tenant.verification_codes ORDER BY identifier")
            .fetch_all(&pool)
            .await
            .expect("codes");
    assert_eq!(codes, vec![("grace".to_owned(),), ("live".to_owned(),)]);
    let mail: Vec<(String,)> =
        sqlx::query_as("SELECT payload->>'case' FROM tenant.outbox ORDER BY payload->>'case'")
            .fetch_all(&pool)
            .await
            .expect("mail");
    assert_eq!(
        mail,
        vec![
            ("malformed_expiry".to_owned(),),
            ("pending".to_owned(),),
            ("recently_delivered".to_owned(),),
            ("retrying".to_owned(),),
        ]
    );
    let deliveries: Vec<(String,)> = sqlx::query_as(
        "SELECT idempotency_key FROM tenant.webhook_deliveries ORDER BY idempotency_key",
    )
    .fetch_all(&pool)
    .await
    .expect("deliveries");
    assert_eq!(
        deliveries,
        vec![
            ("recent_dead_letter".to_owned(),),
            ("recent_replay".to_owned(),),
        ]
    );
    assert!(
        state
            .store
            .import_job_by_key(&tenant, "old-import")
            .await
            .expect("import")
            .is_none()
    );
    assert!(
        state
            .store
            .import_job_by_key(&tenant, "recent-import")
            .await
            .expect("recent import")
            .is_some()
    );
    assert_eq!(
        state
            .store
            .prune_tenant_state(&tenant, 30, 5)
            .await
            .expect("repeat"),
        0
    );
}

/// Every SMTP transport must apply the production address screen before opening a socket.
#[tokio::test]
async fn smtp_production_screen_rejects_private_relays_before_connecting() {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let store =
        monaca_store::Store::from_pools(pool.clone(), pool, monaca_store::StoreConfig::default());
    let mut state = test_state(store);
    let state_mut = std::sync::Arc::get_mut(&mut state).expect("unique state");
    let config = std::sync::Arc::make_mut(&mut state_mut.config);
    config.production = true;
    config.allow_private_outbound = false;
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind relay");
    let port = listener.local_addr().expect("relay address").port();
    for scheme in ["smtp", "smtps", "smtp+starttls"] {
        let connector = monaca_store::DeliveryConnectorRow {
            channel: "email".to_owned(),
            provider: "smtp".to_owned(),
            endpoint: format!("{scheme}://127.0.0.1:{port}"),
            from_address: "sender@example.com".to_owned(),
            from_name: None,
            secret_enc: None,
            enabled: true,
            updated_at: time::OffsetDateTime::now_utc(),
        };
        let error = crate::delivery::deliver_smtp(
            &state,
            &connector,
            Some("user:secret"),
            &serde_json::json!({"to":"recipient@example.com", "subject":"Test", "body":"Test body"}),
        )
        .await
        .expect_err("private relay must be screened before connecting");
        assert_eq!(error, crate::outbound::OutboundRefusal::NonPublic.detail());
    }
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn smtp_starttls_refusal_sends_neither_credentials_nor_message() {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:1/unused")
        .expect("lazy pool");
    let store =
        monaca_store::Store::from_pools(pool.clone(), pool, monaca_store::StoreConfig::default());
    let state = test_state(store);
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind relay");
    let port = listener.local_addr().expect("relay address").port();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.expect("accept");
        let mut stream = BufReader::new(stream);
        stream
            .get_mut()
            .write_all(b"220 test relay\r\n")
            .await
            .expect("greeting");
        let mut command = String::new();
        stream.read_line(&mut command).await.expect("EHLO");
        assert!(command.starts_with("EHLO "));
        stream
            .get_mut()
            .write_all(b"250-test relay\r\n250 AUTH PLAIN LOGIN\r\n")
            .await
            .expect("advertise auth without STARTTLS");
        command.clear();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_line(&mut command),
        )
        .await
        .expect("client closes the refused connection")
        .expect("read");
        assert_eq!(
            read, 0,
            "credentials or mail must never cross the plaintext link"
        );
    });
    let connector = monaca_store::DeliveryConnectorRow {
        channel: "email".to_owned(),
        provider: "smtp".to_owned(),
        endpoint: format!("smtp+starttls://127.0.0.1:{port}"),
        from_address: "sender@example.com".to_owned(),
        from_name: None,
        secret_enc: None,
        enabled: true,
        updated_at: time::OffsetDateTime::now_utc(),
    };
    let result = crate::delivery::deliver_smtp(
        &state,
        &connector,
        Some("user:secret"),
        &serde_json::json!({"to":"recipient@example.com", "subject":"Test", "body":"Test body"}),
    )
    .await;
    assert!(
        result
            .expect_err("STARTTLS is mandatory")
            .contains("SMTP STARTTLS failed")
    );
    server.await.expect("relay assertions");
}

/// A janitor skips row locks and can be run by two server instances without exceeding its batch.
#[tokio::test]
async fn retention_is_bounded_and_skips_locked_rows_across_instances() {
    let Some((state, tenant, _, _, _)) = setup_db_env("retainbatch").await else {
        return;
    };
    let pool = state
        .store
        .tenant_pool(&tenant.db_name)
        .await
        .expect("pool");
    sqlx::query(
        "INSERT INTO tenant.verification_codes
             (id, purpose, identifier, code_hash, expires_at)
         SELECT gen_random_uuid(), 'sign_in', i::text, 'hash', now() - interval '2 hours'
         FROM generate_series(1, 1005) AS i",
    )
    .execute(&pool)
    .await
    .expect("seed backlog");
    let mut locked = pool.begin().await.expect("locking transaction");
    sqlx::query("SELECT id FROM tenant.verification_codes WHERE identifier = '1' FOR UPDATE")
        .fetch_one(&mut *locked)
        .await
        .expect("lock one code");
    let removed = state
        .store
        .prune_tenant_state(&tenant, 30, 5)
        .await
        .expect("first batch");
    assert_eq!(removed, monaca_store::RETENTION_BATCH);
    let (first, second) = tokio::join!(
        state.store.prune_tenant_state(&tenant, 30, 5),
        state.store.prune_tenant_state(&tenant, 30, 5),
    );
    assert_eq!(
        first.expect("first instance") + second.expect("second instance"),
        4
    );
    locked.rollback().await.expect("unlock");
    assert_eq!(
        state
            .store
            .prune_tenant_state(&tenant, 30, 5)
            .await
            .expect("last batch"),
        1
    );
}
