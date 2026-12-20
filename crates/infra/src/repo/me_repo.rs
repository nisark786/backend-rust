//! Full session context query for `GET /auth/me`.
//!
//! Uses two separate transactions with distinct GUC contexts:
//!
//! Transaction 1 — business context only (`app.current_business_id`):
//!   Queries membership, role ownership, and effective permissions.
//!   The `user_businesses_select` policy does NOT fire here because
//!   the business context is set and that policy requires no business context.
//!
//! Transaction 2 — user context only (`app.current_user_id`):
//!   Queries the authenticated user's available businesses.
//!   The `tenant_isolation` policy does NOT expose other tenants' data
//!   because no business context is active.
//!
//! Direct pool queries (no RLS): users.full_name, businesses.name.
//! These tables have no RLS; they are queried by exact PK without context.

use app::auth::MeRepository;
use app::error::AppError;
use domain::auth::{AuthError, IdentifyBusinessRow, MeResponse};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgMeRepository {
    pool: PgPool,
}

impl PgMeRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl MeRepository for PgMeRepository {
    async fn get_me(
        &self,
        user_id: Uuid,
        business_id: Uuid,
        membership_id: Uuid,
        auth_version: i32,
    ) -> Result<MeResponse, AppError> {
        // ----------------------------------------------------------------
        // Direct pool queries — no RLS on users or businesses tables
        // ----------------------------------------------------------------
        let full_name: String = sqlx::query_scalar("SELECT full_name FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::Internal("user not found".into()))?;

        let business_name: String = sqlx::query_scalar("SELECT name FROM businesses WHERE id = $1")
            .bind(business_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or_else(|| AppError::Internal("business not found".into()))?;

        // ----------------------------------------------------------------
        // Transaction 1 — business context only
        // Queries: membership, is_owner, permissions
        // ----------------------------------------------------------------
        let (all_locations, is_owner, permissions) = {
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

            let mem_row = sqlx::query(
                "SELECT all_locations FROM business_memberships
                 WHERE id = $1 AND business_id = $2 AND is_active = true",
            )
            .bind(membership_id)
            .bind(business_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?
            .ok_or(AppError::Auth(AuthError::InactiveMembership))?;

            let all_locations: bool = mem_row.get("all_locations");

            let is_owner: bool = sqlx::query_scalar(
                "SELECT EXISTS(
                   SELECT 1 FROM membership_roles mr
                   JOIN roles r ON r.id = mr.role_id AND r.business_id = mr.business_id
                   WHERE mr.membership_id = $1 AND mr.business_id = $2 AND r.is_owner = TRUE
                 )",
            )
            .bind(membership_id)
            .bind(business_id)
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
            .bind(business_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            tx.commit()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            (all_locations, is_owner, permissions)
        };

        // ----------------------------------------------------------------
        // Transaction 2 — user context only
        // Queries: available businesses for this user
        // The user_businesses_select policy fires here because no
        // business context is active in this transaction.
        // ----------------------------------------------------------------
        let businesses = {
            let mut tx = self
                .pool
                .begin()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
                .bind(user_id.to_string())
                .execute(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            let biz_rows = sqlx::query(
                "SELECT b.id, b.name
                 FROM businesses b
                 JOIN business_memberships bm ON bm.business_id = b.id
                 WHERE bm.user_id = $1 AND bm.is_active = true AND b.is_active = true
                 ORDER BY b.name",
            )
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            tx.commit()
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

            biz_rows
                .iter()
                .map(|r| IdentifyBusinessRow {
                    id: r.get("id"),
                    name: r.get("name"),
                })
                .collect::<Vec<_>>()
        };

        Ok(MeResponse {
            user_id,
            full_name,
            business_id,
            business_name,
            membership_id,
            auth_version,
            is_owner,
            all_locations,
            permissions,
            businesses,
        })
    }
}
