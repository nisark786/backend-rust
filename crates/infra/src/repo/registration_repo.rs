//! Atomic registration persistence: all 8 records in one transaction.

use app::error::AppError;
use app::persistence::RegisterPersistence;
use chrono::Utc;
use domain::auth::{AuthError, RegistrationInput, RegistrationOutput};
use sqlx::PgPool;
use uuid::Uuid;

#[derive(Clone)]
pub struct PgRegistrationPersistence {
    pool: PgPool,
}

impl PgRegistrationPersistence {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl RegisterPersistence for PgRegistrationPersistence {
    async fn create_registration(
        &self,
        input: RegistrationInput,
    ) -> Result<RegistrationOutput, AppError> {
        let mut tx = self
            .pool
            .begin()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let email_verified_at = if input.email_verified {
            Some(Utc::now())
        } else {
            None
        };

        let user_id: Uuid = sqlx::query_scalar(
            "INSERT INTO users (email, full_name, password_hash, google_id, email_verified_at)
             VALUES ($1, $2, $3, $4, $5)
             RETURNING id",
        )
        .bind(&input.email)
        .bind(&input.full_name)
        .bind(&input.password_hash)
        .bind(&input.google_id)
        .bind(email_verified_at)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| {
            if let Some(db_err) = e.as_database_error()
                && db_err.code().as_deref() == Some("23505")
                && db_err.constraint() == Some("users_email_unique")
            {
                return AppError::Auth(AuthError::EmailAlreadyRegistered);
            }
            AppError::Database(e.to_string())
        })?;

        let business_id: Uuid =
            sqlx::query_scalar("INSERT INTO businesses (name) VALUES ($1) RETURNING id")
                .bind(&input.business_name)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
            .bind(business_id.to_string())
            .execute(&mut *tx)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        let membership_id: Uuid = sqlx::query_scalar(
            "INSERT INTO business_memberships (business_id, user_id, all_locations)
             VALUES ($1, $2, true)
             RETURNING id",
        )
        .bind(business_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let role_id: Uuid = sqlx::query_scalar(
            "INSERT INTO roles (business_id, name, description, is_owner, is_system)
             VALUES ($1, 'Owner', 'Full access', true, true)
             RETURNING id",
        )
        .bind(business_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO role_permissions (business_id, role_id, permission_key)
             SELECT $1, $2, key FROM permissions",
        )
        .bind(business_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO membership_roles (business_id, membership_id, role_id)
             VALUES ($1, $2, $3)",
        )
        .bind(business_id)
        .bind(membership_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let session_id: Uuid = sqlx::query_scalar(
            "INSERT INTO refresh_sessions (user_id, business_id, family_id, token_hash, expires_at, absolute_deadline)
             VALUES ($1, $2, $3, $4, LEAST($5::timestamptz,$6),$6)
             RETURNING id",
        )
        .bind(user_id)
        .bind(business_id)
        .bind(input.family_id)
        .bind(&input.token_hash)
        .bind(input.expires_at)
        .bind(input.deadline)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        sqlx::query(
            "INSERT INTO audit_logs (business_id, actor_user_id, action, metadata)
             VALUES ($1, $2, 'auth.register', '{}')",
        )
        .bind(business_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let a = super::access::load(&mut tx, user_id, business_id).await?;
        tx.commit()
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

        Ok(RegistrationOutput {
            user_id,
            business_id,
            membership_id,
            auth_version: a.version,
            is_owner: a.owner,
            permissions: a.permissions,
            session_id,
        })
    }
}
