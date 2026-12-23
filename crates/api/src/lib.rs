//! HTTP/SSE API surface and request/response adapters.

pub mod auth_handlers;
pub mod config;
pub mod error;
pub mod extractors;
pub mod guard;
pub mod state;

use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;

use crate::state::AppState;

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// Builds the assembled HTTP router with shared application state.
pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/ready", get(auth_handlers::ready))
        .route("/auth/login", post(auth_handlers::login))
        .route(
            "/auth/select-business",
            post(auth_handlers::select_business),
        )
        .route("/auth/me", get(auth_handlers::me))
        .route(
            "/auth/switch-business",
            post(auth_handlers::switch_business),
        )
        .route("/auth/refresh", post(auth_handlers::refresh))
        .route("/auth/logout", post(auth_handlers::logout))
        .route("/auth/register", post(auth_handlers::register))
        .route(
            "/auth/verify-registration",
            post(auth_handlers::verify_registration),
        )
        .route("/auth/resend-otp", post(auth_handlers::resend_otp))
        .route("/auth/google", post(auth_handlers::google_sign_in))
        .route(
            "/auth/google/complete",
            post(auth_handlers::google_complete),
        )
        .route(
            "/auth/forgot-password",
            post(auth_handlers::forgot_password),
        )
        .route("/auth/reset-password", post(auth_handlers::reset_password))
        .layer(axum::extract::DefaultBodyLimit::max(16384))
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            guard::protect,
        ))
        .with_state(state)
}
