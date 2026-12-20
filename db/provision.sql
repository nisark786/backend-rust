-- provision.sql
-- One-time infrastructure provisioning. Run as a PostgreSQL superuser before migrations.
-- Idempotent: safe to re-run on an already-provisioned instance.
--
-- Usage:
--   psql "$DATABASE_URL_SUPERUSER" -f backend/db/provision.sql
--
-- After this script, run migrations as tracestack_migrator:
--   DATABASE_URL_MIGRATOR=postgres://tracestack_migrator:PASS@host/db sqlx migrate run

-- ============================================================
-- Roles
-- ============================================================

-- Object owner: NOLOGIN, no BYPASSRLS. All tables/sequences owned by this role.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracestack_owner') THEN
    CREATE ROLE tracestack_owner NOLOGIN;
  END IF;
END $$;

-- Migration executor: LOGIN, runs sqlx migrate run.
-- Member of tracestack_owner to inherit ownership rights on all objects.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracestack_migrator') THEN
    CREATE ROLE tracestack_migrator LOGIN;
  END IF;
END $$;
GRANT tracestack_owner TO tracestack_migrator;

-- Application runtime: LOGIN, least-privilege, restricted grants only.
-- No CREATEROLE, no BYPASSRLS, no SUPERUSER.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracestack_app') THEN
    CREATE ROLE tracestack_app LOGIN;
  END IF;
END $$;

-- Restricted authentication function owner: NOLOGIN, no BYPASSRLS.
-- Owns SECURITY DEFINER functions that perform narrowly scoped auth bootstrap
-- operations (e.g. resolve_refresh_session). Never granted to tracestack_app.
-- tracestack_migrator membership allows migrations to transfer ownership.
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'tracestack_auth_fn') THEN
    CREATE ROLE tracestack_auth_fn NOLOGIN;
  END IF;
END $$;

-- Allow tracestack_migrator to SET ROLE tracestack_app in integration tests
-- and to transfer object ownership to tracestack_app role.
GRANT tracestack_app TO tracestack_migrator;

-- Allow tracestack_migrator to transfer function ownership to tracestack_auth_fn.
-- tracestack_app is NOT granted tracestack_auth_fn — the function owner cannot
-- be assumed by the runtime application role.
GRANT tracestack_auth_fn TO tracestack_migrator;

-- ============================================================
-- Database access
-- ============================================================
-- Replace 'tracestack' with your actual database name before running.
-- GRANT CONNECT ON DATABASE tracestack TO tracestack_migrator, tracestack_app, tracestack_auth_fn;

-- ============================================================
-- Schema access
-- ============================================================
GRANT USAGE ON SCHEMA public TO tracestack_migrator, tracestack_app, tracestack_auth_fn;

-- ============================================================
-- Passwords
-- ============================================================
-- Set passwords via environment-specific tooling (Vault, AWS Secrets Manager, etc.).
-- Example (do NOT hardcode in scripts committed to version control):
--   ALTER ROLE tracestack_migrator PASSWORD 'change-me';
--   ALTER ROLE tracestack_app      PASSWORD 'change-me';

-- ============================================================
-- Notes
-- ============================================================
-- Migration 0002 applies explicit per-table GRANTs to tracestack_app.
-- Migration 0003 creates the resolve_refresh_session SECURITY DEFINER
-- function owned by tracestack_auth_fn and applies corrective privilege changes.
-- DEFAULT PRIVILEGES are NOT used to avoid granting access to _sqlx_migrations.
-- If you need DEFAULT PRIVILEGES for other reasons, ensure _sqlx_migrations is
-- explicitly revoked after migrations run:
--   REVOKE ALL ON TABLE _sqlx_migrations FROM tracestack_app;
--
-- Test-only permissions (integration tests only):
-- The integration test harness connects as the superuser (DATABASE_URL_TEST)
-- and issues SET ROLE tracestack_app to run app-layer assertions.
-- No additional grants are needed in production.
