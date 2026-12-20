//! PostgreSQL append-only audit logger.

use app::auth::AuditLogger;
use app::error::AppError;
use domain::auth::AuditEntry;
use sqlx::PgPool;

#[derive(Clone)]
pub struct PgAuditLogger {
    pool: PgPool,
}

impl PgAuditLogger {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl AuditLogger for PgAuditLogger {
    async fn log(&self, entry: AuditEntry) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO audit_logs (business_id, actor_user_id, action, target_type, target_id, metadata)
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(entry.business_id)
        .bind(entry.actor_user_id)
        .bind(&entry.action)
        .bind(&entry.target_type)
        .bind(entry.target_id)
        .bind(&entry.metadata)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }
}
