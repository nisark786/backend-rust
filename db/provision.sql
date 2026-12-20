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

-- Allow tracestack_migrator to SET ROLE tracestack_app in integration tests.
-- This lets tests run app-layer code as the restricted runtime role.
GRANT tracestack_app TO tracestack_migrator;

-- ============================================================
-- Database access
-- ============================================================
-- Replace 'tracestack' with your actual database name.
-- GRANT CONNECT ON DATABASE tracestack TO tracestack_migrator, tracestack_app;

-- ============================================================
-- Schema access
-- ============================================================
GRANT USAGE ON SCHEMA public TO tracestack_migrator, tracestack_app;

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
-- DEFAULT PRIVILEGES are NOT used to avoid granting access to _sqlx_migrations.
-- If you need DEFAULT PRIVILEGES for other reasons, ensure _sqlx_migrations is
-- explicitly revoked after migrations run:
--   REVOKE ALL ON TABLE _sqlx_migrations FROM tracestack_app;
