//! Atomic refresh token rotation: SELECT FOR UPDATE, membership check,
//! insert new session, revoke old session, audit log — all in one transaction.

use app::error::AppError;
use app::persistence::RotateRefreshPersistence;
use domain::auth::{AuthError, RotateInput, RotateOutput};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgRotateRefreshPersistence {
    pool: PgPool,
}

impl PgRotateRefreshPersistence {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RotateRefreshPersistence for PgRotateRefreshPersistence {
    async fn rotate_refresh(&self, input: RotateInput) -> Result<RotateOutput, AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        super::access::lock(&mut tx, input.new_family_id).await?;
        // Set tenant context for all RLS-protected queries and inserts
        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(input.business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Lock the old session to serialise concurrent rotation attempts
        let old_row = sqlx::query(
            "SELECT id, user_id, revoked_at, expires_at,coalesce(absolute_deadline,expires_at) AS deadline
             FROM refresh_sessions
             WHERE id = $1 AND family_id=$2
             FOR UPDATE",
        )
        .bind(input.old_session_id).bind(input.new_family_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or(AuthError::InvalidCredentials)?;

        if old_row
            .get::<Option<chrono::DateTime<chrono::Utc>>, _>("revoked_at")
            .is_some()
        {
            return Err(AuthError::TokenRevoked.into());
        }

        if old_row.get::<chrono::DateTime<chrono::Utc>, _>("expires_at") < chrono::Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }

        let user_id: Uuid = old_row.get("user_id");

        let deadline: chrono::DateTime<chrono::Utc> = old_row.get("deadline");
        if deadline <= chrono::Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }
        let a = super::access::load(&mut tx, user_id, input.business_id).await?;
        let membership_id = a.id;
        let auth_version = a.version;
        let new_session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions
               (user_id, business_id, family_id, token_hash, expires_at,absolute_deadline)
             VALUES ($1, $2, $3, $4, LEAST($5::timestamptz,$6),$6)
             RETURNING id",
        )
        .bind(user_id)
        .bind(input.business_id)
        .bind(input.new_family_id)
        .bind(&input.new_token_hash)
        .bind(input.new_expires_at)
        .bind(deadline)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = now(), replaced_by_id = $1
             WHERE id = $2",
        )
        .bind(new_session_id)
        .bind(input.old_session_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO audit_logs (business_id, actor_user_id, action, metadata)
             VALUES ($1, $2, 'auth.refresh', '{}')",
        )
        .bind(input.business_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(RotateOutput {
            membership_id,
            auth_version,
            new_session_id,
        })
    }
}
