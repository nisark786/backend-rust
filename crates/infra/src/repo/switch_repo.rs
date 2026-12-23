//! Atomic business-switch persistence: revoke old refresh session under old context,
//! validate target membership and create new session under new context — one transaction.

use app::error::AppError;
use app::persistence::SwitchBusinessPersistence;
use domain::auth::{AuthError, SwitchInput, SwitchOutput};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgSwitchBusinessRepository {
    pool: PgPool,
}

impl PgSwitchBusinessRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SwitchBusinessPersistence for PgSwitchBusinessRepository {
    async fn switch_business(&self, input: SwitchInput) -> Result<SwitchOutput, AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        use super::access::{db, load, lock, tenant};
        if input.new_family_id != input.old_family_id {
            return Err(AuthError::TokenRevoked.into());
        }
        lock(&mut tx, input.old_family_id).await?;
        tenant(&mut tx, input.old_business_id).await?;
        load(&mut tx, input.user_id, input.old_business_id).await?;
        let deadline: chrono::DateTime<chrono::Utc> = sqlx::query_scalar(
            "UPDATE refresh_sessions SET revoked_at=now()
WHERE id=$1 AND user_id=$2 AND family_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp()
RETURNING coalesce(absolute_deadline,expires_at)",
        )
        .bind(input.old_session_id)
        .bind(input.user_id)
        .bind(input.old_family_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db)?
        .ok_or(AuthError::TokenRevoked)?;
        if deadline <= chrono::Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }
        tenant(&mut tx, input.new_business_id).await?;
        let a = load(&mut tx, input.user_id, input.new_business_id).await?;
        let new_session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions
               (user_id, business_id, family_id, token_hash, expires_at,absolute_deadline)
             VALUES ($1, $2, $3, $4, LEAST($5::timestamptz,$6),$6)
             RETURNING id",
        )
        .bind(input.user_id)
        .bind(input.new_business_id)
        .bind(input.new_family_id)
        .bind(&input.new_token_hash)
        .bind(input.new_expires_at)
        .bind(deadline)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO audit_logs (business_id, actor_user_id, action, metadata)
             VALUES ($1, $2, 'auth.switch_business', '{}')",
        )
        .bind(input.new_business_id)
        .bind(input.user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(SwitchOutput {
            full_name: a.full_name,
            business_name: a.business_name,
            membership_id: a.id,
            auth_version: a.version,
            new_session_id,
            permissions: a.permissions,
        })
    }
}
