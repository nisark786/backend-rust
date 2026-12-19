//! HTTP/SSE API surface and request/response adapters.

pub mod config;

use axum::routing::get;
use axum::{Json, Router};
use serde::Serialize;

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

/// Builds the assembled HTTP router.
pub fn router() -> Router {
    Router::new().route("/health", get(health))
}
