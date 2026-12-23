//! PostgreSQL repository for user and business lookups (no RLS tables).

use app::auth::UserRepository;
use app::error::AppError;
use domain::auth::{BusinessRow, IdentifyBusinessRow, UserRow};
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
    async fn find_by_id(&self, id: Uuid) -> Result<Option<UserRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, email, full_name, password_hash, is_active, email_verified_at, google_id
             FROM users
             WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(map_user_row))
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<UserRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, email, full_name, password_hash, is_active, email_verified_at, google_id
             FROM users
             WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(map_user_row))
    }

    async fn find_by_google_id(&self, google_id: &str) -> Result<Option<UserRow>, AppError> {
        let row = sqlx::query(
            "SELECT id, email, full_name, password_hash, is_active, email_verified_at, google_id
             FROM users
             WHERE google_id = $1",
        )
        .bind(google_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(row.map(map_user_row))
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

    async fn list_user_businesses(
        &self,
        user_id: Uuid,
    ) -> Result<Vec<IdentifyBusinessRow>, AppError> {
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

        let rows = sqlx::query(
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

        Ok(rows
            .iter()
            .map(|r| IdentifyBusinessRow {
                id: r.get("id"),
                name: r.get("name"),
            })
            .collect())
    }

    async fn update_password_hash(&self, user_id: Uuid, new_hash: &str) -> Result<(), AppError> {
        sqlx::query("UPDATE users SET password_hash = $1 WHERE id = $2")
            .bind(new_hash)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }

    async fn revoke_all_sessions_for_user(&self, user_id: Uuid) -> Result<(), AppError> {
        sqlx::query("SELECT revoke_all_user_sessions($1)")
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;
        Ok(())
    }
}

fn map_user_row(r: sqlx::postgres::PgRow) -> UserRow {
    UserRow {
        id: r.get("id"),
        email: r.get("email"),
        full_name: r.get("full_name"),
        password_hash: r.get("password_hash"),
        is_active: r.get("is_active"),
        email_verified_at: r.get("email_verified_at"),
        google_id: r.get("google_id"),
    }
}
