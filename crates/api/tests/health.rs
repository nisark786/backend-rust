use api::config::Config;
use api::router;
use api::state::AppState;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use infra::jwt::JwtService;
use serde_json::Value;
use tower::ServiceExt;

fn test_state() -> AppState {
    let pool = sqlx::postgres::PgPoolOptions::new()
        .connect_lazy("postgres://localhost/fake_for_tests")
        .expect("lazy pool");
    let jwt_service = JwtService::new(b"test-secret-at-least-32-bytes-long!!");
    AppState::new(pool, jwt_service)
}

#[tokio::test]
async fn health_returns_200_ok_json() {
    let response = router(test_state())
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), StatusCode::OK);

    let body = to_bytes(response.into_body(), 1024)
        .await
        .expect("body bytes");
    let json: Value = serde_json::from_slice(&body).expect("valid json");
    assert_eq!(json["status"], "ok");
}

#[tokio::test]
async fn unknown_route_returns_404() {
    let response = router(test_state())
        .oneshot(
            Request::builder()
                .uri("/does-not-exist")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn config_uses_defaults_and_rejects_invalid_values() {
    let cfg = Config::from_values(None, None, None).expect("default config");
    assert_eq!(cfg.app_env, "development");
    assert_eq!(cfg.bind_addr.to_string(), "127.0.0.1:8080");

    assert_eq!(
        Config::from_values(Some("  "), None, None),
        Err(api::config::ConfigError::EmptyAppEnv)
    );
    assert!(matches!(
        Config::from_values(None, Some("not-an-ip"), None),
        Err(api::config::ConfigError::InvalidHost(_))
    ));
    assert!(matches!(
        Config::from_values(None, None, Some("99999")),
        Err(api::config::ConfigError::InvalidPort(_))
    ));
}
