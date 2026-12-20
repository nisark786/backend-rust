//! PostgreSQL refresh token lookup and family revocation.

use app::auth::RefreshTokenLookup;
use app::error::AppError;
use domain::auth::RefreshSessionRow;
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgRefreshTokenLookup {
    pool: PgPool,
}

impl PgRefreshTokenLookup {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RefreshTokenLookup for PgRefreshTokenLookup {
    /// Find a session by its token hash via the SECURITY DEFINER function
    /// `resolve_refresh_session`, which runs as `tracestack_auth_fn` and
    /// has a narrowly scoped SELECT policy. tracestack_app has no direct
    /// unrestricted SELECT on refresh_sessions.
    async fn find_by_hash(&self, token_hash: &str) -> Result<Option<RefreshSessionRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, user_id, business_id, family_id, token_hash,
                    expires_at, revoked_at, replaced_by_id
             FROM public.resolve_refresh_session($1)",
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

    /// Revoke all tokens in a family. Sets app.current_business_id inside a
    /// transaction so the refresh_update RLS policy is satisfied. The user_id
    /// filter prevents cross-user revocation.
    async fn revoke_family(
        &self,
        family_id: Uuid,
        user_id: Uuid,
        business_id: Uuid,
    ) -> Result<(), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = now()
             WHERE family_id = $1 AND user_id = $2 AND revoked_at IS NULL",
        )
        .bind(family_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(())
    }
}
