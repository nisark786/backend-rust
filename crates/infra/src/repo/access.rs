//! Shared tenant authorization and session transition primitives.
use app::error::AppError;
use domain::auth::AuthError;
use domain::rbac::{AccessDecision, AccessPolicy, OverrideEffect, evaluate_permission};
use sqlx::{PgConnection, Row};
use uuid::Uuid;

pub(crate) fn db(e: sqlx::Error) -> AppError {
    AppError::Database(e.to_string())
}

pub(crate) async fn lock(conn: &mut PgConnection, family: Uuid) -> Result<(), AppError> {
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(family.to_string())
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

pub(crate) async fn tenant(conn: &mut PgConnection, business: Uuid) -> Result<(), AppError> {
    sqlx::query("SELECT set_config('app.current_business_id',$1,true)")
        .bind(business.to_string())
        .execute(conn)
        .await
        .map_err(db)?;
    Ok(())
}

pub(crate) struct Access {
    pub id: Uuid,
    pub version: i32,
    pub full_name: String,
    pub business_name: String,
    pub owner: bool,
    pub all: bool,
    pub locations: Vec<String>,
    pub permissions: Vec<String>,
}

// The caller must already hold the transaction's tenant context.
pub(crate) async fn load(
    conn: &mut PgConnection,
    user: Uuid,
    business: Uuid,
) -> Result<Access, AppError> {
    let m=sqlx::query("SELECT m.id,m.auth_version,m.all_locations,m.is_active,u.full_name,b.name,
        u.is_active AS enabled,b.is_active AS operating,
        EXISTS (SELECT FROM membership_roles mr JOIN roles r ON r.id=mr.role_id
            WHERE mr.membership_id=m.id AND r.is_owner) AS owner
        FROM business_memberships m JOIN users u ON u.id=m.user_id JOIN businesses b ON b.id=m.business_id
        WHERE m.user_id=$1 AND m.business_id=$2 FOR SHARE OF m")
        .bind(user).bind(business).fetch_optional(&mut *conn).await.map_err(db)?.ok_or(AuthError::MembershipNotFound)?;
    if !m.get::<bool, _>("enabled") {
        return Err(AuthError::InactiveUser.into());
    }
    if !m.get::<bool, _>("operating") {
        return Err(AuthError::InactiveBusiness.into());
    }
    if !m.get::<bool, _>("is_active") {
        return Err(AuthError::InactiveMembership.into());
    }
    let id: Uuid = m.get("id");
    let locations:Vec<String>=sqlx::query_scalar("SELECT l.id::text FROM membership_locations ml JOIN locations l ON l.id=ml.location_id WHERE ml.membership_id=$1 AND l.is_active ORDER BY l.id")
        .bind(id).fetch_all(&mut *conn).await.map_err(db)?;
    let mut policy = AccessPolicy {
        is_active: true,
        is_owner: m.get("owner"),
        all_locations: m.get("all_locations"),
        allowed_locations: locations.iter().cloned().collect(),
        role_permissions: Default::default(),
        overrides: Default::default(),
    };
    let rows=sqlx::query("SELECT p.key,o.effect,EXISTS(SELECT FROM membership_roles mr JOIN role_permissions rp ON rp.role_id=mr.role_id
        WHERE mr.membership_id=$1 AND rp.permission_key=p.key) AS granted
        FROM permissions p LEFT JOIN membership_permission_overrides o ON o.membership_id=$1 AND o.permission_key=p.key ORDER BY p.key")
        .bind(id).fetch_all(conn).await.map_err(db)?;
    let mut permissions = Vec::new();
    for row in rows {
        let key: String = row.get("key");
        if row.get::<bool, _>("granted") {
            policy.role_permissions.insert(key.clone());
        }
        if let Some(effect) = row.get::<Option<String>, _>("effect") {
            policy.overrides.insert(
                key.clone(),
                if effect == "allow" {
                    OverrideEffect::Allow
                } else {
                    OverrideEffect::Deny
                },
            );
        }
        if evaluate_permission(&policy, &key, None) == AccessDecision::Allow {
            permissions.push(key);
        }
    }
    Ok(Access {
        id,
        version: m.get("auth_version"),
        owner: policy.is_owner,
        all: policy.all_locations,
        locations,
        permissions,
        full_name: m.get("full_name"),
        business_name: m.get("name"),
    })
}
