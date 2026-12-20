-- provision.sql
-- One-time infrastructure provisioning. Run as a PostgreSQL superuser before migrations.
-- Idempotent: safe to re-run on an already-provisioned instance.
--
-- Run as administrator in a dedicated Trace Stack database before SQLx.
-- See DATABASE.md for the mandatory post-migration privilege cleanup.
BEGIN;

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

-- Runtime tests connect as the actual login, never through the migrator.
REVOKE tracestack_app FROM tracestack_migrator;
GRANT tracestack_auth_fn TO tracestack_migrator;

DO $$
BEGIN
    IF EXISTS (
        SELECT FROM pg_roles
        WHERE rolname IN ('tracestack_app', 'tracestack_owner',
                           'tracestack_migrator', 'tracestack_auth_fn')
          AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
    ) OR pg_has_role('tracestack_app', 'tracestack_owner', 'MEMBER')
      OR pg_has_role('tracestack_app', 'tracestack_auth_fn', 'MEMBER')
      OR pg_has_role('tracestack_app', 'tracestack_migrator', 'MEMBER') THEN
        RAISE EXCEPTION 'Unsafe Trace Stack role attributes or inherited privileges';
    END IF;
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO tracestack_migrator, tracestack_app',
                   current_database());
END $$;

CREATE EXTENSION IF NOT EXISTS pgcrypto;
REVOKE CREATE ON SCHEMA public FROM PUBLIC, tracestack_app;
GRANT USAGE ON SCHEMA public TO tracestack_app, tracestack_auth_fn;
GRANT USAGE, CREATE ON SCHEMA public TO tracestack_owner, tracestack_migrator;

-- The new function owner needs CREATE during the ownership transfer in 0003.
-- Do not reopen this window on subsequent deployments.
DO $$
BEGIN
    IF to_regprocedure('public.resolve_refresh_session(text)') IS NULL THEN
        GRANT CREATE ON SCHEMA public TO tracestack_auth_fn;
    END IF;
END $$;

-- Adopt only known application objects on upgrades, including databases
-- originally migrated by an administrator. Never reassign unrelated objects.
DO $$
DECLARE
    obj text;
BEGIN
    FOREACH obj IN ARRAY ARRAY[
        '_sqlx_migrations', 'businesses', 'locations', 'users',
        'business_memberships', 'permissions', 'roles', 'role_permissions',
        'membership_roles', 'membership_locations', 'membership_permission_overrides',
        'refresh_sessions', 'audit_logs', 'auth_events', 'selection_challenges'
    ] LOOP
        IF to_regclass('public.' || obj) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE public.%I OWNER TO tracestack_owner', obj);
        END IF;
    END LOOP;
END $$;
COMMIT;
