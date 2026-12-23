//! Atomic session creation persistence: membership check, policy load,
//! refresh session, and audit log in one transaction.

use app::error::AppError;
use app::persistence::CreateSessionPersistence;
use domain::auth::{AuthError, SessionInput, SessionOutput};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgCreateSessionPersistence {
    pool: PgPool,
}

impl PgCreateSessionPersistence {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl CreateSessionPersistence for PgCreateSessionPersistence {
    async fn create_session(&self, input: SessionInput) -> Result<SessionOutput, AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        // Set tenant context for all RLS-protected queries and inserts
        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(input.business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        if let Some(hash) = input.challenge {
            let claimed=sqlx::query("UPDATE selection_challenges SET consumed_at=now() WHERE challenge_hash=$1 AND user_id=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()").bind(hash).bind(input.user_id).execute(&mut *tx).await.map_err(super::access::db)?;
            if claimed.rows_affected() != 1 {
                return Err(AuthError::ChallengeInvalid.into());
            }
        }
        let a = super::access::load(&mut tx, input.user_id, input.business_id).await?;
        let session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions
               (user_id, business_id, family_id, token_hash, expires_at,absolute_deadline)
             VALUES ($1, $2, $3, $4, LEAST($5::timestamptz,$6),$6)
             RETURNING id",
        )
        .bind(input.user_id)
        .bind(input.business_id)
        .bind(input.family_id)
        .bind(&input.token_hash)
        .bind(input.expires_at)
        .bind(input.deadline)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO audit_logs (business_id, actor_user_id, action, metadata)
             VALUES ($1, $2, 'auth.login', '{}')",
        )
        .bind(input.business_id)
        .bind(input.user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(SessionOutput {
            membership_id: a.id,
            auth_version: a.version,
            is_owner: a.owner,
            all_locations: a.all,
            permissions: a.permissions,
            session_id,
        })
    }
}
