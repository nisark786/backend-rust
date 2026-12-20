//! Atomic selection challenge persistence: issue and single-use consume.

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
        // Opportunistically clean up expired challenges for this user
        sqlx::query(
            "DELETE FROM selection_challenges
             WHERE user_id = $1 AND expires_at < now() - interval '1 hour'",
        )
        .bind(input.user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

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
