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
