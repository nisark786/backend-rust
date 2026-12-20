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
        session_id: Uuid,
        auth_version: i32,
    ) -> Result<MeResponse, AppError> {
        use super::access::{db, load, tenant};
        let a = {
            let mut tx = self.pool.begin().await.map_err(db)?;
            tenant(&mut tx, business_id).await?;
            let valid:bool=sqlx::query_scalar("SELECT EXISTS(SELECT FROM refresh_sessions WHERE id=$1 AND user_id=$2 AND business_id=$3 AND revoked_at IS NULL AND coalesce(absolute_deadline,expires_at)>clock_timestamp() AND expires_at>clock_timestamp())").bind(session_id).bind(user_id).bind(business_id).fetch_one(&mut *tx).await.map_err(db)?;
            if !valid {
                return Err(AuthError::TokenRevoked.into());
            }
            let a = load(&mut tx, user_id, business_id).await?;
            if a.id != membership_id || a.version != auth_version {
                return Err(AuthError::TokenRevoked.into());
            }
            tx.commit().await.map_err(db)?;
            a
        };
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
            business_id,
            full_name: a.full_name,
            business_name: a.business_name,
            membership_id,
            auth_version,
            is_owner: a.owner,
            all_locations: a.all,
            allowed_location_ids: a.locations,
            permissions: a.permissions,
            businesses,
        })
    }
}
