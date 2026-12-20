//! PostgreSQL repository for user, business, and membership lookups.

use app::auth::UserRepository;
use app::error::AppError;
use domain::auth::{BusinessRow, IdentifyBusinessRow, MembershipRow, UserRow};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgUserRepository {
    pool: PgPool,
}

impl PgUserRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl UserRepository for PgUserRepository {
    async fn find_by_phone(&self, phone: &str) -> Result<Option<UserRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, phone_number, full_name, password_hash, is_active
             FROM users
             WHERE phone_number = $1",
        )
        .bind(phone)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(|r| UserRow {
            id: r.get("id"),
            phone_number: r.get("phone_number"),
            full_name: r.get("full_name"),
            password_hash: r.get("password_hash"),
            is_active: r.get("is_active"),
        }))
    }

    async fn find_business(&self, id: Uuid) -> Result<Option<BusinessRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, name, is_active
             FROM businesses
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(|r| BusinessRow {
            id: r.get("id"),
            name: r.get("name"),
            is_active: r.get("is_active"),
        }))
    }

    async fn find_membership(
        &self,
        user_id: Uuid,
        business_id: Uuid,
    ) -> Result<Option<MembershipRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, business_id, user_id, is_active, all_locations, auth_version
             FROM business_memberships
             WHERE user_id = $1 AND business_id = $2",
        )
        .bind(user_id)
        .bind(business_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(|r| MembershipRow {
            id: r.get("id"),
            business_id: r.get("business_id"),
            user_id: r.get("user_id"),
            is_active: r.get("is_active"),
            all_locations: r.get("all_locations"),
            auth_version: r.get("auth_version"),
        }))
    }

    async fn list_user_businesses(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<IdentifyBusinessRow>, AppError> {
        let rows = sqlx::query(
            "SELECT b.id, b.name
             FROM businesses b
             JOIN business_memberships bm ON bm.business_id = b.id
             WHERE bm.user_id = $1 AND bm.is_active = true AND b.is_active = true
             ORDER BY b.name",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(rows
            .iter()
            .map(|r| IdentifyBusinessRow {
                id: r.get("id"),
                name: r.get("name"),
            })
            .collect())
    }
}
