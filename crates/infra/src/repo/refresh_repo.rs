//! PostgreSQL repository for refresh token sessions.

use app::auth::RefreshTokenRepository;
use app::error::AppError;
use domain::auth::{NewRefreshSession, RefreshSessionRow};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgRefreshTokenRepository {
    pool: PgPool,
}

impl PgRefreshTokenRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RefreshTokenRepository for PgRefreshTokenRepository {
    async fn store(&self, session: NewRefreshSession) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO refresh_sessions (user_id, business_id, family_id, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(session.user_id)
        .bind(session.business_id)
        .bind(session.family_id)
        .bind(&session.token_hash)
        .bind(session.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<RefreshSessionRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, user_id, business_id, family_id, token_hash,
                    expires_at, revoked_at, replaced_by_id
             FROM refresh_sessions
             WHERE token_hash = $1",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(|r| RefreshSessionRow {
            id: r.get("id"),
            user_id: r.get("user_id"),
            business_id: r.get("business_id"),
            family_id: r.get("family_id"),
            token_hash: r.get("token_hash"),
            expires_at: r.get("expires_at"),
            revoked_at: r.get("revoked_at"),
            replaced_by_id: r.get("replaced_by_id"),
        }))
    }

    async fn revoke_family(&self, family_id: Uuid) -> Result<(), AppError> {
        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = now()
             WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    async fn replace(&self, old_id: Uuid, new_session: NewRefreshSession) -> Result<(), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let new_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions (user_id, business_id, family_id, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(new_session.user_id)
        .bind(new_session.business_id)
        .bind(new_session.family_id)
        .bind(&new_session.token_hash)
        .bind(new_session.expires_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = now(), replaced_by_id = $1
             WHERE id = $2",
        )
        .bind(new_id)
        .bind(old_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }
}
