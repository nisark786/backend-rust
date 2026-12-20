//! Global authentication event logger — writes to auth_events (no RLS).

use app::error::AppError;
use app::persistence::AuthEventLogger;
use domain::auth::AuthEvent;
use sqlx::PgPool;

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
        .map_err(|e| {
            tracing::warn!(event_type = %event.event_type, "auth event persistence failed");
            AppError::Database(e.to_string())
        })?;

        Ok(())
    }
}
