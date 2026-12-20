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

    async fn phone_exists(&self, phone: &str) -> Result<bool, AppError> {
        let row = sqlx::query("SELECT 1 FROM users WHERE phone_number = $1")
            .bind(phone)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(row.is_some())
    }

    async fn create_user_with_business(
        &self,
        phone: &str,
        full_name: &str,
        password_hash: &str,
        business_name: &str,
    ) -> Result<(Uuid, Uuid), AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let user_id: Uuid =
            sqlx::query_scalar("INSERT INTO users (phone_number, full_name, password_hash) VALUES ($1, $2, $3) RETURNING id")
                .bind(phone)
                .bind(full_name)
                .bind(password_hash)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        let business_id: Uuid =
            sqlx::query_scalar("INSERT INTO businesses (name) VALUES ($1) RETURNING id")
                .bind(business_name)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let membership_id: Uuid = sqlx::query_scalar(
            "INSERT INTO business_memberships (business_id, user_id, all_locations) VALUES ($1, $2, true) RETURNING id",
        )
        .bind(business_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let role_id: Uuid = sqlx::query_scalar(
            "INSERT INTO roles (business_id, name, description, is_owner, is_system) VALUES ($1, 'Owner', 'Full access', true, true) RETURNING id",
        )
        .bind(business_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO role_permissions (business_id, role_id, permission_key) SELECT $1, $2, key FROM permissions",
        )
        .bind(business_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO membership_roles (business_id, membership_id, role_id) VALUES ($1, $2, $3)",
        )
        .bind(business_id)
        .bind(membership_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok((user_id, business_id))
    }
}
