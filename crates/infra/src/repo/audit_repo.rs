//! Authentication event logger for the global auth_events table (no RLS).

use app::error::AppError;
use app::persistence::AuthEventLogger;
use domain::auth::AuthEvent;
use sqlx::PgPool;

/// Writes pre-auth and session management events to auth_events.
/// No tenant context required. Failures are non-fatal (callers use `let _ = ...`).
#[derive(Clone)]
pub struct PgAuthEventLogger {
    pool: PgPool,
}

impl PgAuthEventLogger {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AuthEventLogger for PgAuthEventLogger {
    async fn log_event(&self, event: AuthEvent) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO auth_events (event_type, phone_number, user_id, metadata)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&event.event_type)
        .bind(&event.phone_number)
        .bind(event.user_id)
        .bind(&event.metadata)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }
}
