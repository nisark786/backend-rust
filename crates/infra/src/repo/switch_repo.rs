//! Atomic business-switch persistence: revoke old refresh family under old context,
//! validate target membership and create new session under new context — one transaction.

use app::error::AppError;
use app::persistence::SwitchBusinessPersistence;
use domain::auth::{AuthError, SwitchInput, SwitchOutput};
use sqlx::{PgPool, Row};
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

        // Phase 1 — old business context: revoke the old refresh family
        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(input.old_business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "UPDATE refresh_sessions
             SET revoked_at = now()
             WHERE family_id = $1 AND revoked_at IS NULL",
        )
        .bind(input.old_family_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        // Phase 2 — new business context: validate membership, create new session
        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(input.new_business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let mem_row = sqlx::query(
            "SELECT id, is_active, auth_version
             FROM business_memberships
             WHERE user_id = $1 AND business_id = $2",
        )
        .bind(input.user_id)
        .bind(input.new_business_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or(AuthError::MembershipNotFound)?;

        if !mem_row.get::<bool, _>("is_active") {
            return Err(AuthError::InactiveMembership.into());
        }

        let membership_id: Uuid = mem_row.get("id");
        let auth_version: i32 = mem_row.get("auth_version");

        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
             FROM membership_roles mr
             JOIN role_permissions rp
               ON rp.role_id = mr.role_id AND rp.business_id = mr.business_id
             WHERE mr.membership_id = $1 AND mr.business_id = $2",
        )
        .bind(membership_id)
        .bind(input.new_business_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let new_session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions
               (user_id, business_id, family_id, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(input.user_id)
        .bind(input.new_business_id)
        .bind(input.new_family_id)
        .bind(&input.new_token_hash)
        .bind(input.new_expires_at)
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
            membership_id,
            auth_version,
            new_session_id,
            permissions,
        })
    }
}
