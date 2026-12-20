//! PostgreSQL integration tests for Row-Level Security and tenant isolation.
//!
//! **These tests require a live PostgreSQL instance and are gated behind the
//! `postgres-integration-tests` feature. They will FAIL (not skip) when
//! `DATABASE_URL_TEST` is unset.**
//!
//! Prerequisites:
//!   - Migrations 0001, 0002, and 0003 applied
//!   - `tracestack_app` and `tracestack_auth_fn` roles created (via db/provision.sql)
//!   - `DATABASE_URL_TEST` env var set to a **superuser** connection URL
//!     (the superuser role has BYPASSRLS, needed for seeding RLS-protected tables)
//!
//! Run command:
//!   DATABASE_URL_TEST=postgres://postgres:pass@localhost/tracestack_test \
//!     cargo test -p infra --features postgres-integration-tests -- --test-threads=4
//!
//! Each test uses two connection types:
//!   - `pool` (superuser): for seeding test data, bypasses RLS
//!   - `app_conn(&pool)` (tracestack_app): for assertions, subject to RLS
//!
//! Context-sensitive assertions always use explicit transactions — `set_config`
//! with `is_local = true` is transaction-scoped, so it must be in the same
//! transaction as the query that relies on it.

#![cfg(feature = "postgres-integration-tests")]

use sqlx::{Acquire, PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Connect to DATABASE_URL_TEST. Panics if the env var is unset or the
/// connection fails. Tests MUST NOT skip silently when the DB is unavailable.
async fn connect() -> PgPool {
    let url = std::env::var("DATABASE_URL_TEST")
        .expect("DATABASE_URL_TEST must be set to run postgres-integration-tests");
    PgPoolOptions::new()
        .max_connections(10)
        .connect(&url)
        .await
        .expect("failed to connect to DATABASE_URL_TEST")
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

/// Assert the current role and verify it is not a superuser and not BYPASSRLS.
async fn assert_restricted_role(conn: &mut sqlx::pool::PoolConnection<sqlx::Postgres>) {
    let role: String = sqlx::query_scalar("SELECT current_user")
        .fetch_one(&mut **conn)
        .await
        .expect("get current_user");
    assert_eq!(role, "tracestack_app", "must be running as tracestack_app");

    let is_super: bool =
        sqlx::query_scalar("SELECT rolsuper FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut **conn)
            .await
            .expect("check superuser");
    assert!(!is_super, "tracestack_app must not be a superuser");

    let bypass_rls: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = current_user")
            .fetch_one(&mut **conn)
            .await
            .expect("check bypassrls");
    assert!(!bypass_rls, "tracestack_app must not have BYPASSRLS");
}

/// Begin a transaction on an app connection with business context set.
async fn begin_with_tenant<'c>(
    conn: &'c mut sqlx::pool::PoolConnection<Postgres>,
    business_id: Uuid,
) -> Transaction<'c, Postgres> {
    let mut tx = conn.begin().await.expect("begin tx");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(business_id.to_string())
        .execute(&mut *tx)
        .await
        .expect("set tenant context");
    tx
}

/// Begin a transaction on an app connection with user context set (pre-tenant phase).
async fn begin_with_user<'c>(
    conn: &'c mut sqlx::pool::PoolConnection<Postgres>,
    user_id: Uuid,
) -> Transaction<'c, Postgres> {
    let mut tx = conn.begin().await.expect("begin tx");
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(user_id.to_string())
        .execute(&mut *tx)
        .await
        .expect("set user context");
    tx
}

/// Create a test user, business, and membership using the superuser (admin) connection.
/// Returns (user_id, business_id, membership_id).
async fn seed_tenant(pool: &PgPool) -> (Uuid, Uuid, Uuid) {
    let user_id = Uuid::new_v4();
    let business_id = Uuid::new_v4();
    let membership_id = Uuid::new_v4();

    let bytes = user_id.as_bytes();
    let suffix = u64::from_be_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]) % 10_000_000_000u64;
    let phone = format!("+91{:010}", suffix);

    sqlx::query(
        "INSERT INTO users (id, phone_number, full_name, password_hash, is_active)
         VALUES ($1, $2, 'Test User', 'hash', true)",
    )
    .bind(user_id)
    .bind(phone)
    .execute(pool)
    .await
    .expect("insert user");

    sqlx::query("INSERT INTO businesses (id, name, is_active) VALUES ($1, $2, true)")
        .bind(business_id)
        .bind(format!("Biz-{}", &business_id.to_string()[..8]))
        .execute(pool)
        .await
        .expect("insert business");

    // business_memberships has FORCE RLS — set context in a transaction
    let mut tx = pool.begin().await.expect("begin seed tx");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(business_id.to_string())
        .execute(&mut *tx)
        .await
        .expect("set seed context");
    sqlx::query(
        "INSERT INTO business_memberships
            (id, user_id, business_id, is_active, all_locations, auth_version)
         VALUES ($1, $2, $3, true, true, 1)",
    )
    .bind(membership_id)
    .bind(user_id)
    .bind(business_id)
    .execute(&mut *tx)
    .await
    .expect("insert membership");
    tx.commit().await.expect("commit seed tx");

    (user_id, business_id, membership_id)
}

/// Seed a refresh session with tenant context. Returns session_id and token_hash.
async fn seed_refresh_session(pool: &PgPool, user_id: Uuid, biz_id: Uuid) -> (Uuid, String) {
    let session_id = Uuid::new_v4();
    let family_id = Uuid::new_v4();
    let token_hash = format!("hash-{session_id}");

    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_id.to_string())
        .execute(&mut *tx)
        .await
        .expect("set seed context");
    sqlx::query(
        "INSERT INTO refresh_sessions
            (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(session_id)
    .bind(user_id)
    .bind(biz_id)
    .bind(family_id)
    .bind(&token_hash)
    .execute(&mut *tx)
    .await
    .expect("insert session");
    tx.commit().await.expect("commit");

    (session_id, token_hash)
}

// ---------------------------------------------------------------------------
// Database provisioning verification
// ---------------------------------------------------------------------------

#[tokio::test]
async fn provisioning_runtime_role_identity_and_privileges() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;
    assert_restricted_role(&mut conn).await;
}

#[tokio::test]
async fn provisioning_runtime_cannot_modify_schema() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("CREATE TABLE _test_schema_guard (id INT)")
        .execute(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not be able to CREATE TABLE"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_modify_migration_history() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("SELECT * FROM _sqlx_migrations LIMIT 1")
        .fetch_optional(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not have SELECT on _sqlx_migrations"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_modify_permission_catalog() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query(
        "INSERT INTO permissions (key, module, description) VALUES ('test:priv', 'test', 'test')",
    )
    .execute(&mut *conn)
    .await;
    assert!(
        err.is_err(),
        "tracestack_app must not INSERT into permissions"
    );

    let err2 = sqlx::query("DELETE FROM permissions WHERE key = 'test:priv'")
        .execute(&mut *conn)
        .await;
    assert!(
        err2.is_err(),
        "tracestack_app must not DELETE from permissions"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_delete_selection_challenges() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    // This must fail because tracestack_app was not granted DELETE on selection_challenges
    let err = sqlx::query("DELETE FROM selection_challenges WHERE expires_at < now()")
        .execute(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not have DELETE on selection_challenges"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_update_businesses() {
    let pool = connect().await;
    let (_, business_id, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // UPDATE privilege was revoked from tracestack_app in migration 0003
    let err = sqlx::query("UPDATE businesses SET name = 'hack' WHERE id = $1")
        .bind(business_id)
        .execute(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not have UPDATE on businesses"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_read_auth_events() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("SELECT * FROM auth_events LIMIT 1")
        .fetch_optional(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not have SELECT on auth_events"
    );
}

#[tokio::test]
async fn provisioning_runtime_cannot_modify_audit_records() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE 1=0")
        .execute(&mut *conn)
        .await;
    assert!(
        err.is_err(),
        "tracestack_app must not have UPDATE on audit_logs"
    );

    let err2 = sqlx::query("DELETE FROM audit_logs WHERE 1=0")
        .execute(&mut *conn)
        .await;
    assert!(
        err2.is_err(),
        "tracestack_app must not have DELETE on audit_logs"
    );
}

// ---------------------------------------------------------------------------
// Membership discovery isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rls_memberships_no_context_returns_zero_rows() {
    let pool = connect().await;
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
async fn rls_memberships_empty_string_context_fails_safely() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    // Setting context to empty string must NOT return any rows (nullif guard)
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query("SELECT set_config('app.current_business_id', '', true)")
        .execute(&mut *tx)
        .await
        .expect("set empty context");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
        .fetch_one(&mut *tx)
        .await
        .expect("query");
    tx.commit().await.expect("commit");

    assert_eq!(count, 0, "empty GUC must not expose any memberships");
}

#[tokio::test]
async fn rls_memberships_user_context_returns_own_rows() {
    let pool = connect().await;
    let (user_id, _biz, _mem) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let mut tx = begin_with_user(&mut conn, user_id).await;
    let rows: Vec<Uuid> =
        sqlx::query_scalar("SELECT id FROM business_memberships WHERE user_id = $1")
            .bind(user_id)
            .fetch_all(&mut *tx)
            .await
            .expect("query memberships");
    tx.commit().await.expect("commit");

    assert!(
        !rows.is_empty(),
        "user should see their own memberships with user_id context"
    );
}

#[tokio::test]
async fn rls_memberships_user_context_does_not_expose_other_users() {
    let pool = connect().await;
    let (user_a, _biz_a, _mem_a) = seed_tenant(&pool).await;
    let (user_b, _biz_b, _mem_b) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let mut tx = begin_with_user(&mut conn, user_a).await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships WHERE user_id = $1")
            .bind(user_b)
            .fetch_one(&mut *tx)
            .await
            .expect("query");
    tx.commit().await.expect("commit");

    assert_eq!(
        count, 0,
        "user_a context must not expose user_b's memberships"
    );
}

#[tokio::test]
async fn rls_memberships_tenant_context_isolates_businesses() {
    let pool = connect().await;
    let (_user_a, biz_a, _mem_a) = seed_tenant(&pool).await;
    let (_user_b, biz_b, _mem_b) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let mut tx = begin_with_tenant(&mut conn, biz_a).await;
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships WHERE business_id = $1")
            .bind(biz_b)
            .fetch_one(&mut *tx)
            .await
            .expect("query");
    tx.commit().await.expect("commit");

    assert_eq!(count, 0, "biz_a context must not expose biz_b memberships");
}

#[tokio::test]
async fn rls_memberships_both_contexts_do_not_expand_tenant_visibility() {
    let pool = connect().await;
    // user_a is a member of BOTH biz_a and biz_b
    let (user_a, biz_a, _) = seed_tenant(&pool).await;
    let (_, biz_b, _) = seed_tenant(&pool).await;
    // Add user_a to biz_b
    let mut tx = pool.begin().await.expect("begin");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_b.to_string())
        .execute(&mut *tx)
        .await
        .expect("set seed ctx");
    sqlx::query(
        "INSERT INTO business_memberships (user_id, business_id, is_active, all_locations, auth_version)
         VALUES ($1, $2, true, true, 1)",
    )
    .bind(user_a)
    .bind(biz_b)
    .execute(&mut *tx)
    .await
    .expect("seed user_a into biz_b");
    tx.commit().await.expect("commit");

    let mut conn = app_conn(&pool).await;

    // With BOTH contexts set (business context takes priority; user context must NOT expand)
    let mut tx = conn.begin().await.expect("begin");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_a.to_string())
        .execute(&mut *tx)
        .await
        .expect("set biz ctx");
    sqlx::query("SELECT set_config('app.current_user_id', $1, true)")
        .bind(user_a.to_string())
        .execute(&mut *tx)
        .await
        .expect("set user ctx");

    // With business context active, user_businesses_select policy does NOT fire
    // (it requires no business context). Only tenant_isolation applies.
    let count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships WHERE business_id = $1")
            .bind(biz_b) // biz_b's row must NOT be visible under biz_a context
            .fetch_one(&mut *tx)
            .await
            .expect("query");
    tx.commit().await.expect("commit");

    assert_eq!(
        count, 0,
        "user_id context must not expand tenant visibility when business context is active"
    );
}

#[tokio::test]
async fn rls_memberships_context_does_not_leak_across_transactions() {
    let pool = connect().await;
    let (user_id, _biz_id, _mem_id) = seed_tenant(&pool).await;

    // Transaction 1: set user context, see rows, commit
    {
        let mut conn = app_conn(&pool).await;
        let mut tx = begin_with_user(&mut conn, user_id).await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
            .fetch_one(&mut *tx)
            .await
            .expect("query in tx1");
        assert!(count > 0, "should see rows with user context in tx1");
        tx.commit().await.expect("commit tx1");
    }

    // Transaction 2 on a fresh connection: no context — should see no rows
    {
        let mut conn = app_conn(&pool).await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
            .fetch_one(&mut *conn)
            .await
            .expect("query in conn2 (no context)");
        assert_eq!(count, 0, "context must not persist across connections");
    }
}

#[tokio::test]
async fn rls_memberships_context_does_not_leak_on_rollback() {
    let pool = connect().await;
    let (user_id, _biz_id, _mem_id) = seed_tenant(&pool).await;

    let mut conn = app_conn(&pool).await;

    // Start a transaction, set user context, then roll it back
    {
        let mut tx = begin_with_user(&mut conn, user_id).await;
        let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
            .fetch_one(&mut *tx)
            .await
            .expect("query in rolled-back tx");
        assert!(count > 0, "rows visible in tx");
        tx.rollback().await.expect("rollback");
    }

    // After rollback, context must be gone — no rows without context
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM business_memberships")
        .fetch_one(&mut *conn)
        .await
        .expect("query after rollback");
    assert_eq!(count, 0, "context must not leak after transaction rollback");
}

// ---------------------------------------------------------------------------
// Refresh sessions — restricted resolution via SECURITY DEFINER function
// ---------------------------------------------------------------------------

#[tokio::test]
async fn rls_refresh_function_resolves_known_session() {
    let pool = connect().await;
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let (session_id, token_hash) = seed_refresh_session(&pool, user_id, biz_id).await;

    // The function must resolve the session without any context set
    let mut conn = app_conn(&pool).await;
    let found_id: Option<Uuid> = sqlx::query_scalar("SELECT id FROM resolve_refresh_session($1)")
        .bind(&token_hash)
        .fetch_optional(&mut *conn)
        .await
        .expect("function call must succeed");

    assert_eq!(
        found_id,
        Some(session_id),
        "function must return the correct session"
    );
}

#[tokio::test]
async fn rls_refresh_function_returns_nothing_for_unknown_hash() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let found: Option<Uuid> = sqlx::query_scalar("SELECT id FROM resolve_refresh_session($1)")
        .bind("no-such-hash")
        .fetch_optional(&mut *conn)
        .await
        .expect("function call must succeed");

    assert!(found.is_none(), "unknown hash must return no rows");
}

#[tokio::test]
async fn rls_refresh_direct_select_without_context_is_denied() {
    let pool = connect().await;
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let (_, token_hash) = seed_refresh_session(&pool, user_id, biz_id).await;

    let mut conn = app_conn(&pool).await;

    // Direct table SELECT without tenant context: tracestack_app no longer has
    // the permissive refresh_read policy; refresh_tenant_select requires context.
    // The row must NOT be visible via direct query.
    let found: Option<Uuid> =
        sqlx::query_scalar("SELECT id FROM refresh_sessions WHERE token_hash = $1")
            .bind(&token_hash)
            .fetch_optional(&mut *conn)
            .await
            .expect("query must succeed (no rows, not an error)");

    assert!(
        found.is_none(),
        "direct SELECT on refresh_sessions without context must return no rows"
    );
}

#[tokio::test]
async fn rls_refresh_direct_select_all_is_empty_without_context() {
    let pool = connect().await;
    // Seed some data so there is something to block
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let _ = seed_refresh_session(&pool, user_id, biz_id).await;

    let mut conn = app_conn(&pool).await;

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM refresh_sessions")
        .fetch_one(&mut *conn)
        .await
        .expect("query must succeed");

    assert_eq!(
        count, 0,
        "unrestricted SELECT on refresh_sessions must return 0 rows without context"
    );
}

#[tokio::test]
async fn rls_refresh_insert_requires_tenant_context() {
    let pool = connect().await;
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // WITHOUT context — INSERT must fail
    let err = sqlx::query(
        "INSERT INTO refresh_sessions
            (id, user_id, business_id, family_id, token_hash, expires_at)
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

    // WITH context — INSERT must succeed
    let new_id = Uuid::new_v4();
    let mut tx = begin_with_tenant(&mut conn, biz_id).await;
    sqlx::query(
        "INSERT INTO refresh_sessions
            (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(new_id)
    .bind(user_id)
    .bind(biz_id)
    .bind(Uuid::new_v4())
    .bind(format!("with-ctx-{new_id}"))
    .execute(&mut *tx)
    .await
    .expect("INSERT with context must succeed");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn rls_refresh_cross_tenant_insert_is_rejected() {
    let pool = connect().await;
    let (user_a, biz_a, _) = seed_tenant(&pool).await;
    let (_, biz_b, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    // Set context to biz_a, try to INSERT a session for biz_b
    let mut tx = begin_with_tenant(&mut conn, biz_a).await;
    let err = sqlx::query(
        "INSERT INTO refresh_sessions
            (id, user_id, business_id, family_id, token_hash, expires_at)
         VALUES ($1, $2, $3, $4, $5, now() + interval '7 days')",
    )
    .bind(Uuid::new_v4())
    .bind(user_a)
    .bind(biz_b) // different from context
    .bind(Uuid::new_v4())
    .bind(format!("cross-{}", Uuid::new_v4()))
    .execute(&mut *tx)
    .await;
    tx.rollback().await.ok();

    assert!(err.is_err(), "cross-tenant INSERT must be rejected");
}

#[tokio::test]
async fn rls_refresh_family_revocation_works() {
    let pool = connect().await;
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let (_, token_hash) = seed_refresh_session(&pool, user_id, biz_id).await;

    // Resolve session via function to get family_id
    let mut conn = app_conn(&pool).await;
    let family_id: Uuid = sqlx::query_scalar("SELECT family_id FROM resolve_refresh_session($1)")
        .bind(&token_hash)
        .fetch_one(&mut *conn)
        .await
        .expect("resolve session");

    // Revoke family (uses refresh_update with business context)
    let mut tx = begin_with_tenant(&mut conn, biz_id).await;
    sqlx::query(
        "UPDATE refresh_sessions SET revoked_at = now()
         WHERE family_id = $1 AND user_id = $2 AND revoked_at IS NULL",
    )
    .bind(family_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .expect("revocation must succeed");
    tx.commit().await.expect("commit");

    // Verify revoked_at is now set via function
    let revoked_at: Option<chrono::DateTime<chrono::Utc>> =
        sqlx::query_scalar("SELECT revoked_at FROM resolve_refresh_session($1)")
            .bind(&token_hash)
            .fetch_optional(&mut *conn)
            .await
            .expect("resolve")
            .flatten();

    assert!(revoked_at.is_some(), "revocation must be persisted");
}

// ---------------------------------------------------------------------------
// Business selection challenges
// ---------------------------------------------------------------------------

#[tokio::test]
async fn selection_challenge_issuance_succeeds_without_delete_privilege() {
    let pool = connect().await;
    let (user_id, _, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let challenge_hash = format!("ch-{}", Uuid::new_v4());
    let result = sqlx::query(
        "INSERT INTO selection_challenges (user_id, challenge_hash, expires_at)
         VALUES ($1, $2, now() + interval '5 minutes')",
    )
    .bind(user_id)
    .bind(&challenge_hash)
    .execute(&mut *conn)
    .await;

    assert!(
        result.is_ok(),
        "challenge issuance must succeed: {:?}",
        result
    );
}

#[tokio::test]
async fn selection_challenge_expired_cannot_be_consumed() {
    let pool = connect().await;
    let (user_id, _, _) = seed_tenant(&pool).await;
    let challenge_hash = format!("exp-{}", Uuid::new_v4());

    // Seed an already-expired challenge as superuser
    sqlx::query(
        "INSERT INTO selection_challenges (user_id, challenge_hash, expires_at)
         VALUES ($1, $2, now() - interval '1 minute')",
    )
    .bind(user_id)
    .bind(&challenge_hash)
    .execute(&pool)
    .await
    .expect("seed expired challenge");

    let mut conn = app_conn(&pool).await;
    let consumed: Option<Uuid> = sqlx::query_scalar(
        "WITH c AS (
           UPDATE selection_challenges SET consumed_at = now()
           WHERE challenge_hash = $1 AND expires_at > now() AND consumed_at IS NULL
           RETURNING user_id
         ) SELECT user_id FROM c",
    )
    .bind(&challenge_hash)
    .fetch_optional(&mut *conn)
    .await
    .expect("query");

    assert!(
        consumed.is_none(),
        "expired challenge must not be consumable"
    );
}

#[tokio::test]
async fn selection_challenge_consumed_cannot_be_reused() {
    let pool = connect().await;
    let (user_id, _, _) = seed_tenant(&pool).await;
    let challenge_hash = format!("used-{}", Uuid::new_v4());

    // Seed an already-consumed challenge as superuser
    sqlx::query(
        "INSERT INTO selection_challenges (user_id, challenge_hash, expires_at, consumed_at)
         VALUES ($1, $2, now() + interval '5 minutes', now())",
    )
    .bind(user_id)
    .bind(&challenge_hash)
    .execute(&pool)
    .await
    .expect("seed consumed challenge");

    let mut conn = app_conn(&pool).await;
    let consumed: Option<Uuid> = sqlx::query_scalar(
        "WITH c AS (
           UPDATE selection_challenges SET consumed_at = now()
           WHERE challenge_hash = $1 AND expires_at > now() AND consumed_at IS NULL
           RETURNING user_id
         ) SELECT user_id FROM c",
    )
    .bind(&challenge_hash)
    .fetch_optional(&mut *conn)
    .await
    .expect("query");

    assert!(
        consumed.is_none(),
        "consumed challenge must not be reusable"
    );
}

#[tokio::test]
async fn selection_challenge_concurrent_consumption_has_one_success() {
    let pool = connect().await;
    let (user_id, _, _) = seed_tenant(&pool).await;
    let challenge_hash = format!("conc-{}", Uuid::new_v4());

    sqlx::query(
        "INSERT INTO selection_challenges (user_id, challenge_hash, expires_at)
         VALUES ($1, $2, now() + interval '5 minutes')",
    )
    .bind(user_id)
    .bind(&challenge_hash)
    .execute(&pool)
    .await
    .expect("seed challenge");

    // Fire 5 concurrent consumption attempts
    let consume = |pool: PgPool, hash: String| async move {
        let mut conn = app_conn(&pool).await;
        sqlx::query_scalar::<_, Option<Uuid>>(
            "WITH c AS (
               UPDATE selection_challenges SET consumed_at = now()
               WHERE challenge_hash = $1 AND expires_at > now() AND consumed_at IS NULL
               RETURNING user_id
             ) SELECT user_id FROM c",
        )
        .bind(hash)
        .fetch_optional(&mut *conn)
        .await
        .expect("query")
        .flatten()
    };

    let futures: Vec<_> = (0..5)
        .map(|_| consume(pool.clone(), challenge_hash.clone()))
        .collect();
    let results = futures::future::join_all(futures).await;

    let successes = results.iter().filter(|r| r.is_some()).count();
    assert_eq!(
        successes, 1,
        "exactly one concurrent consumption must succeed"
    );
}

// ---------------------------------------------------------------------------
// Audit isolation
// ---------------------------------------------------------------------------

#[tokio::test]
async fn auth_events_insert_works_without_context() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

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

#[tokio::test]
async fn auth_events_select_is_denied_for_runtime_role() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query("SELECT * FROM auth_events LIMIT 1")
        .fetch_optional(&mut *conn)
        .await;

    assert!(
        err.is_err(),
        "tracestack_app must not have SELECT on auth_events"
    );
}

#[tokio::test]
async fn rls_audit_logs_insert_without_context_is_rejected() {
    let pool = connect().await;
    let (user_id, _, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let err = sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'test.action', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(Uuid::new_v4())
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
    let pool = connect().await;
    let (user_id, biz_id, _) = seed_tenant(&pool).await;
    let mut conn = app_conn(&pool).await;

    let log_id = Uuid::new_v4();
    let mut tx = begin_with_tenant(&mut conn, biz_id).await;
    sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'test.action', '{}'::jsonb)",
    )
    .bind(log_id)
    .bind(biz_id)
    .bind(user_id)
    .execute(&mut *tx)
    .await
    .expect("audit_logs INSERT with context must succeed");
    tx.commit().await.expect("commit");
}

#[tokio::test]
async fn rls_audit_logs_tenant_a_cannot_read_tenant_b() {
    let pool = connect().await;
    let (user_a, biz_a, _) = seed_tenant(&pool).await;
    let (_user_b, biz_b, _) = seed_tenant(&pool).await;

    // Seed log for biz_a
    let mut tx = pool.begin().await.expect("begin seed tx");
    sqlx::query("SELECT set_config('app.current_business_id', $1, true)")
        .bind(biz_a.to_string())
        .execute(&mut *tx)
        .await
        .expect("set seed ctx");
    sqlx::query(
        "INSERT INTO audit_logs (id, business_id, actor_user_id, action, metadata)
         VALUES ($1, $2, $3, 'admin.seed', '{}'::jsonb)",
    )
    .bind(Uuid::new_v4())
    .bind(biz_a)
    .bind(user_a)
    .execute(&mut *tx)
    .await
    .expect("seed audit log");
    tx.commit().await.expect("commit seed");

    let mut conn = app_conn(&pool).await;
    let mut tx = begin_with_tenant(&mut conn, biz_b).await;
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_logs WHERE business_id = $1")
        .bind(biz_a)
        .fetch_one(&mut *tx)
        .await
        .expect("query");
    tx.commit().await.expect("commit");

    assert_eq!(count, 0, "biz_b context must not expose biz_a audit logs");
}

#[tokio::test]
async fn rls_audit_logs_cannot_be_updated_or_deleted_by_runtime() {
    let pool = connect().await;
    let mut conn = app_conn(&pool).await;

    let err_upd = sqlx::query("UPDATE audit_logs SET action = 'tampered' WHERE 1=0")
        .execute(&mut *conn)
        .await;
    assert!(err_upd.is_err(), "runtime must not UPDATE audit_logs");

    let err_del = sqlx::query("DELETE FROM audit_logs WHERE 1=0")
        .execute(&mut *conn)
        .await;
    assert!(err_del.is_err(), "runtime must not DELETE from audit_logs");
}
