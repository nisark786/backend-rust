//! Atomic session creation persistence: membership check, policy load,
//! refresh session, and audit log in one transaction.

use app::error::AppError;
use app::persistence::CreateSessionPersistence;
use domain::auth::{AuthError, SessionInput, SessionOutput};
use sqlx::{PgPool, Row};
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

        let mem_row = sqlx::query(
            "SELECT id, is_active, all_locations, auth_version
             FROM business_memberships
             WHERE user_id = $1 AND business_id = $2",
        )
        .bind(input.user_id)
        .bind(input.business_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?
        .ok_or(AuthError::MembershipNotFound)?;

        if !mem_row.get::<bool, _>("is_active") {
            return Err(AuthError::InactiveMembership.into());
        }

        let membership_id: Uuid = mem_row.get("id");
        let auth_version: i32 = mem_row.get("auth_version");
        let all_locations: bool = mem_row.get("all_locations");

        let is_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(
               SELECT 1 FROM membership_roles mr
               JOIN roles r ON r.id = mr.role_id AND r.business_id = mr.business_id
               WHERE mr.membership_id = $1 AND mr.business_id = $2 AND r.is_owner = TRUE
             )",
        )
        .bind(membership_id)
        .bind(input.business_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let permissions: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
             FROM membership_roles mr
             JOIN role_permissions rp
               ON rp.role_id = mr.role_id AND rp.business_id = mr.business_id
             WHERE mr.membership_id = $1 AND mr.business_id = $2",
        )
        .bind(membership_id)
        .bind(input.business_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions
               (user_id, business_id, family_id, token_hash, expires_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(input.user_id)
        .bind(input.business_id)
        .bind(input.family_id)
        .bind(&input.token_hash)
        .bind(input.expires_at)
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
            membership_id,
            auth_version,
            is_owner,
            all_locations,
            permissions,
            session_id,
        })
    }
}
