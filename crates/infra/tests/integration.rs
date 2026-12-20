//! Integration tests for Row-Level Security and tenant isolation.
//!
//! These tests require a running PostgreSQL instance with:
//!   - Migrations 0001 and 0002 applied
//!   - `tracestack_migrator` role (admin-level, runs migrations, creates test data)
//!   - `tracestack_app` role (restricted runtime role, subject to RLS)
//!   - `DATABASE_URL_TEST` env var pointing to a migrator-level connection
//!
//! Tests are skipped (not failed) when DATABASE_URL_TEST is unset.
//!
//! Each test acquires a dedicated connection, sets `SET ROLE tracestack_app`, and
//! verifies RLS behaviour from the restricted role's perspective.

use sqlx::{Acquire, PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Connect to DATABASE_URL_TEST. Returns None if the env var is not set.
async fn connect() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL_TEST").ok()?;
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .expect("failed to connect to DATABASE_URL_TEST");
    Some(pool)
}

/// Acquire a connection from the pool and switch it to `tracestack_app`.
/// All app-level operations must run through this connection so RLS applies.
async fn app_conn(pool: &PgPool) -> sqlx::pool::PoolConnection<sqlx::Postgres> {
    let mut conn = pool.acquire().await.expect("acquire connection");
    sqlx::query("SET ROLE tracestack_app")
        .execute(&mut *conn)
        .await
        .expect("SET ROLE tracestack_app");
    conn
}

/// Create a test user, business, and membership using the admin connection.
/// Returns (user_id, business_id, membership_id).
async fn seed_tenant(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let user_id = Uuid::new_v4();
    let business_id = Uuid::new_v4();
    let membership_id = Uuid::new_v4();

    // Insert as admin (bypasses RLS)
    sqlx::query(
        "INSERT INTO users (id, phone_number, full_name, password_hash, is_active)
         VALUES ($1, $2, 'Test User', 'hash', true)",
    )
    .bind(user_id)
    .bind(format!(
        "+91{}",
        user_id.to_string()[..10].replace('-', "")
    ))
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query("INSERT INTO businesses (id, name, is_active) VALUES ($1, $2, true)")
        .bind(business_id)
        .bind(format!("Biz-{}", &business_id.to_string()[..8]))
        .execute(pool)
        .await
        .expect("insert business");

    sqlx::query(
        "INSERT INTO business_memberships (id, user_id, business_id, is_active, all_locations, auth_version)
         VALUES ($1, $2, $3, true, true, 1)",
    )
    .bind(membership_id)
    .bind(user_id)
    .bind(business_id)
    .execute(pool)
    .await
    .expect("insert membership");

    (user_id, business_id, membership_id)
}

// ---------------------------------------------------------------------------
// RLS isolation: SELECT on business_memberships
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rls_memberships_no_context_returns_zero_rows() {
    let Some(pool) = connect().await else { return };
    let mut conn = app_conn(&pool).await;

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
        .fetch_one(&mut *conn)
        .await
        .expect("query");

    assert_eq!(
        count, 0,
        "without context, no memberships should be visible"
    );
}

#[tokio::test]
async fn rls_memberships_user_context_returns_own_rows() {
    let Some(pool) = connect().await else { return };
    let (user_id, _biz, _mem) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // Set user context (pre-tenant phase)
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(user_id.to_string())
        .execute(&mut *conn)
        .await
        .expect("set user context");

    let rows: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM business_memberships WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut *conn)
            .await
            .expect("query memberships");

    assert!(
        !rows.is_empty(),
        "user should see their own memberships with user_id context"
    );
}

#[tokio::test]
async fn rls_memberships_user_context_does_not_expose_other_users() {
    let Some(pool) = connect().await else { return };
    let (user_a, _biz_a, _mem_a) = seed_tenant(&pool).await;
    let (user_b, _biz_b, _mem_b) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // Set context to user_a
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(user_a.to_string())
        .execute(&mut *conn)
        .await
        .expect("set user context");

    // Should NOT see user_b's memberships
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships WHERE user_id = $1")
            .bind(user_b)
            .fetch_one(&mut *conn)
            .await
            .expect("query");

    assert_eq!(
        count, 0,
        "user_a context must not expose user_b's memberships"
    );
}

#[tokio::test]
async fn rls_memberships_tenant_context_isolates_businesses() {
    let Some(pool) = connect().await else { return };
    let (_user_a, biz_a, _mem_a) = seed_tenant(&pool).await;
    let (_user_b, biz_b, _mem_b) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // Set context to business A
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_a.to_string())
        .execute(&mut *conn)
        .await
        .expect("set tenant context");

    // Business B data must be invisible
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships WHERE business_id = $1")
            .bind(biz_b)
            .fetch_one(&mut *conn)
            .await
            .expect("query");

    assert_eq!(
        count, 0,
        "business A context must not expose business B's memberships"
    );
}

// ---------------------------------------------------------------------------
// RLS: refresh_sessions — split policies
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rls_refresh_sessions_select_permissive() {
    let Some(pool) = connect().await else { return };
    let (user_id, biz_id, _mem_id) = seed_tenant(&pool).await;
    let session_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();

    // Insert a refresh session as admin
    sqlx::query(
        "INSERT INTO refresh_sessions (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(biz_id)
    .bind(family_id)
    .bind(format!("hash-{session_id}"))
    .execute(&pool)
    .await
    .expect("insert session as admin");

    // As app role WITHOUT context, SELECT should still work (refresh_read: USING(true))
    let mut conn = app_conn(&pool).await;
    let found_id: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM refresh_sessions WHERE token_hash = $1")
            .bind(format!("hash-{session_id}"))
            .fetch_optional(&mut *conn)
            .await
            .expect("query");

    assert_eq!(
        found_id,
        Some(session_id),
        "refresh_read policy must allow SELECT without context"
    );
}

#[tokio::test]
async fn rls_refresh_sessions_insert_requires_tenant_context() {
    let Some(pool) = connect().await else { return };
    let (user_id, biz_id, _mem_id) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // WITHOUT context — INSERT should fail
    let err = sqlx::query(
        "INSERT INTO refresh_sessions (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(Uuid::new_v4())
    .bind(user_id)
    .bind(biz_id)
    .bind(Uuid::new_v4())
    .bind(format!("no-ctx-{}", Uuid::new_v4()))
    .execute(&mut *conn)
    .await;

    assert!(
        err.is_err(),
        "INSERT into refresh_sessions must fail without tenant context"
    );

    // WITH context — INSERT should succeed
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_id.to_string())
        .execute(&mut *conn)
        .await
        .expect("set context");

    let new_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO refresh_sessions (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(new_id)
    .bind(user_id)
    .bind(biz_id)
    .bind(Uuid::new_v4())
    .bind(format!("with-ctx-{new_id}"))
    .execute(&mut *conn)
    .await
    .expect("INSERT with context must succeed");
}

// ---------------------------------------------------------------------------
// RLS: audit_logs — INSERT requires tenant context with non-NULL business_id
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rls_audit_logs_insert_without_context_is_rejected() {
    let Some(pool) = connect().await else { return };
    let (user_id, _biz_id, _mem_id) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'test.action', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4()) // random business_id, no context set
    .bind(user_id)
    .execute(&mut *conn)
    .await;

    assert!(
        err.is_err(),
        "audit_logs INSERT must fail without tenant context"
    );
}

#[tokio::test]
async fn rls_audit_logs_insert_with_context_succeeds() {
    let Some(pool) = connect().await else { return };
    let (user_id, biz_id, _mem_id) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_id.to_string())
        .execute(&mut *conn)
        .await
        .expect("set context");

    let log_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'test.action', '{}'::jsonb)",
    )
    .bind(log_id)
    .bind(biz_id)
    .bind(user_id)
    .execute(&mut *conn)
    .await
    .expect("audit_logs INSERT with context must succeed");
}

#[tokio::test]
async fn rls_audit_logs_select_scoped_to_tenant() {
    let Some(pool) = connect().await else { return };
    let (user_a, biz_a, _) = seed_tenant(&pool).await;
    let (_user_b, biz_b, _) = seed_tenant(&pool).await;

    // Insert log for biz_a as admin
    sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'admin.seed', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(biz_a)
    .bind(user_a)
    .execute(&pool)
    .await
    .expect("seed audit log");

    let mut conn = app_conn(&pool).await;

    // Set context to biz_b — should NOT see biz_a's logs
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_b.to_string())
        .execute(&mut *conn)
        .await
        .expect("set context");

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE business_id = $1")
        .bind(biz_a)
        .fetch_one(&mut *conn)
        .await
        .expect("query");

    assert_eq!(count, 0, "biz_b context must not expose biz_a's audit logs");
}

// ---------------------------------------------------------------------------
// auth_events — no RLS, INSERT works without context
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_events_insert_works_without_context() {
    let Some(pool) = connect().await else { return };
    let mut conn = app_conn(&pool).await;

    // No SET ROLE context needed
    let event_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO auth_events (id, event_type, metadata)
         VALUES ($1, 'auth.login', '{}'::jsonb)",
    )
    .bind(event_id)
    .execute(&mut *conn)
    .await
    .expect("auth_events INSERT must succeed without any context");
}

// ---------------------------------------------------------------------------
// _sqlx_migrations — tracestack_app must NOT have access
// ---------------------------------------------------------------------------

#[tokio::test]
async fn app_role_cannot_access_sqlx_migrations() {
    let Some(pool) = connect().await else { return };
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("SELECT * FROM _sqlx_migrations LIMIT 1")
        .fetch_optional(&mut *conn)
        .await;

    assert!(
        err.is_err(),
        "tracestack_app must not have SELECT on _sqlx_migrations"
    );
}

// ---------------------------------------------------------------------------
// Context locality — SET LOCAL is transaction-scoped
// ---------------------------------------------------------------------------

#[tokio::test]
async fn set_local_context_does_not_leak_across_transactions() {
    let Some(pool) = connect().await else { return };
    let (user_id, _biz_id, _mem_id) = seed_tenant(&pool).await;

    // Transaction 1: set user context, see rows, commit
    {
        let mut conn = app_conn(&pool).await;
        let mut tx = conn.begin().await.expect("begin tx1");
        sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
            .bind(user_id.to_string())
            .execute(&mut *tx)
            .await
            .expect("set context in tx1");
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
            .fetch_one(&mut *tx)
            .await
            .expect("query in tx1");
        assert!(count > 0, "should see rows with context in tx1");
        tx.commit().await.expect("commit tx1");
    }

    // Transaction 2 on a fresh connection: no context — should see no rows
    {
        let mut conn = app_conn(&pool).await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
            .fetch_one(&mut *conn)
            .await
            .expect("query in conn2");
        assert_eq!(
            count, 0,
            "context must not persist across connections/transactions"
        );
    }
}
