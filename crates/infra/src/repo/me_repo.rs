//! Full session context query for `GET /auth/me`.
//!
//! Sets both `app.current_business_id` and `app.current_user_id` in one transaction
//! so membership, policy, and businesses list all resolve correctly under RLS.

use app::auth::MeRepository;
use app::error::AppError;
use domain::auth::{IdentifyBusinessRow, MeResponse};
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

        sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
            .bind(user_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let full_name: String = sqlx::query_scalar("SELECT full_name FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let business_name: String = sqlx::query_scalar("SELECT name FROM businesses WHERE id = $1")
            .bind(business_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let mem_row = sqlx::query(
            "SELECT all_locations FROM business_memberships
             WHERE id = $1 AND business_id = $2",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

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

        let businesses = biz_rows
            .iter()
            .map(|r| IdentifyBusinessRow {
                id: r.get("id"),
                name: r.get("name"),
            })
            .collect();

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
