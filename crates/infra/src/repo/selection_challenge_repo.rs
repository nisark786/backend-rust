//! Atomic selection challenge persistence: issue and single-use consume.
//!
//! Maintenance: expired selection challenges accumulate over time.
//! Clean them up periodically using a privileged maintenance identity
//! (tracestack_migrator or a dedicated maintenance role):
//!
//!   DELETE FROM selection_challenges WHERE expires_at < now() - interval '1 hour';
//!
//! This DELETE must NOT run on the request path under tracestack_app,
//! which does not have DELETE privileges on selection_challenges.

use app::error::AppError;
use app::persistence::SelectionChallengePersistence;
use domain::auth::{ConsumeChallengeOutput, SelectionChallengeInput};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgSelectionChallengePersistence {
    pool: PgPool,
}

impl PgSelectionChallengePersistence {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl SelectionChallengePersistence for PgSelectionChallengePersistence {
    async fn issue_challenge(&self, input: SelectionChallengeInput) -> Result<(), AppError> {
        sqlx::query(
            "INSERT INTO selection_challenges (user_id, challenge_hash, expires_at)
             VALUES ($1, $2, $3)",
        )
        .bind(input.user_id)
        .bind(&input.challenge_hash)
        .bind(input.expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }

    async fn resolve_challenge(
        &self,
        hash: &str,
    ) -> Result<Option<ConsumeChallengeOutput>, AppError> {
        let id:Option<Uuid>=sqlx::query_scalar("SELECT user_id FROM selection_challenges WHERE challenge_hash=$1 AND consumed_at IS NULL AND expires_at>now()").bind(hash).fetch_optional(&self.pool).await.map_err(super::access::db)?;
        Ok(id.map(|user_id| ConsumeChallengeOutput { user_id }))
    }
    async fn consume_challenge(
        &self,
        challenge_hash: &str,
    ) -> Result<Option<ConsumeChallengeOutput>, AppError> {
        // Atomic single-use consumption via UPDATE CTE
        let user_id: Option<Uuid> = sqlx::query_scalar(
            "WITH consumed AS (
               UPDATE selection_challenges
               SET consumed_at = now()
               WHERE challenge_hash = $1
                 AND expires_at > now()
                 AND consumed_at IS NULL
               RETURNING user_id
             )
             SELECT user_id FROM consumed",
        )
        .bind(challenge_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(user_id.map(|uid| ConsumeChallengeOutput { user_id: uid }))
    }
}
