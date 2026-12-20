//! Loads AccessPolicy from PostgreSQL for a given membership.

use std::collections::{HashMap, HashSet};

use app::auth::PolicyRepository;
use app::error::AppError;
use domain::rbac::{AccessPolicy, OverrideEffect};
use sqlx::{PgPool, Row};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgPolicyRepository {
    pool: PgPool,
}

impl PgPolicyRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }
}

impl PolicyRepository for PgPolicyRepository {
    async fn load_access_policy(
        &self,
        membership_id: Uuid,
        business_id: Uuid,
    ) -> Result<AccessPolicy, AppError> {
        let membership = sqlx::query(
            "SELECT is_active, all_locations
             FROM business_memberships
             WHERE id = $1 AND business_id = $2",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let is_active: bool = membership.get("is_active");
        let all_locations: bool = membership.get("all_locations");

        let is_owner: bool = sqlx::query_scalar(
            "SELECT EXISTS(
               SELECT 1 FROM membership_roles mr
               JOIN roles r ON r.id = mr.role_id AND r.business_id = mr.business_id
               WHERE mr.membership_id = $1 AND mr.business_id = $2 AND r.is_owner = TRUE
             )",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let perm_rows: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT rp.permission_key
             FROM membership_roles mr
             JOIN role_permissions rp ON rp.role_id = mr.role_id AND rp.business_id = mr.business_id
             WHERE mr.membership_id = $1 AND mr.business_id = $2",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let role_permissions: HashSet<String> = perm_rows.into_iter().collect();

        let location_rows = sqlx::query(
            "SELECT location_id::text AS location_id
             FROM membership_locations
             WHERE membership_id = $1 AND business_id = $2",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let allowed_locations: HashSet<String> =
            location_rows.iter().map(|r| r.get("location_id")).collect();

        let override_rows = sqlx::query(
            "SELECT permission_key, effect
             FROM membership_permission_overrides
             WHERE membership_id = $1 AND business_id = $2",
        )
        .bind(membership_id)
        .bind(business_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| AppError::Database(e.to_string()))?;

        let overrides: HashMap<String, OverrideEffect> = override_rows
            .iter()
            .map(|r| {
                let key: String = r.get("permission_key");
                let eff: String = r.get("effect");
                let effect = match eff.as_str() {
                    "allow" => OverrideEffect::Allow,
                    _ => OverrideEffect::Deny,
                };
                (key, effect)
            })
            .collect();

        Ok(AccessPolicy {
            is_active,
            is_owner,
            all_locations,
            allowed_locations,
            role_permissions,
            overrides,
        })
    }
}
