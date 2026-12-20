-- 0002_rls_and_access_control.sql
-- Corrective migration: RLS policy hardening, auth_events/selection_challenges tables,
-- explicit least-privilege grants, and performance indexes.
--
-- Prerequisites: Run backend/db/provision.sql before this migration to create
-- tracestack_owner, tracestack_migrator, and tracestack_app roles.

-- ============================================================
-- Guard: fail fast if roles are missing
-- ============================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracestack_app') THEN
        RAISE EXCEPTION 'Role tracestack_app not found. Run backend/db/provision.sql first.';
    END IF;
END $$;

-- ============================================================
-- New table: auth_events (global, no RLS, pre-auth event log)
-- ============================================================
CREATE TABLE IF NOT EXISTS auth_events (
    id           UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    event_type   TEXT        NOT NULL,
    phone_number TEXT,
    user_id      UUID        REFERENCES users(id),
    metadata     JSONB       NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- New table: selection_challenges (global, no RLS, single-use)
-- ============================================================
CREATE TABLE IF NOT EXISTS selection_challenges (
    id             UUID        PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID        NOT NULL REFERENCES users(id),
    challenge_hash TEXT        NOT NULL UNIQUE,
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================
-- Fix tenant_isolation policies: nullif('', '') cast guard
--
-- Original USING: business_id = current_setting('app.current_business_id', true)::uuid
-- Bug: when GUC is set to '' (empty string), ::uuid cast raises an error.
-- Fix: nullif(current_setting(..., true), '')::uuid safely returns NULL instead.
--
-- Tables: locations, roles, role_permissions, membership_roles,
--         membership_locations, membership_permission_overrides
-- (business_memberships gets additional policy below; handled separately)
-- (refresh_sessions and audit_logs get split policies below; handled separately)
-- ============================================================

-- locations
DROP POLICY IF EXISTS tenant_isolation ON locations;
CREATE POLICY tenant_isolation ON locations
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- roles
DROP POLICY IF EXISTS tenant_isolation ON roles;
CREATE POLICY tenant_isolation ON roles
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- role_permissions
DROP POLICY IF EXISTS tenant_isolation ON role_permissions;
CREATE POLICY tenant_isolation ON role_permissions
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- membership_roles
DROP POLICY IF EXISTS tenant_isolation ON membership_roles;
CREATE POLICY tenant_isolation ON membership_roles
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- membership_locations
DROP POLICY IF EXISTS tenant_isolation ON membership_locations;
CREATE POLICY tenant_isolation ON membership_locations
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- membership_permission_overrides
DROP POLICY IF EXISTS tenant_isolation ON membership_permission_overrides;
CREATE POLICY tenant_isolation ON membership_permission_overrides
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- ============================================================
-- business_memberships: fix nullif + add user_businesses_select
-- The user_businesses_select policy allows pre-tenant business listing
-- by matching app.current_user_id (set before business selection).
-- Both policies OR: a row is visible if either GUC matches.
-- ============================================================
DROP POLICY IF EXISTS tenant_isolation ON business_memberships;
CREATE POLICY tenant_isolation ON business_memberships
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

DROP POLICY IF EXISTS user_businesses_select ON business_memberships;
CREATE POLICY user_businesses_select ON business_memberships
    FOR SELECT
    USING (user_id = nullif(current_setting('app.current_user_id', true), '')::uuid);

-- ============================================================
-- refresh_sessions: replace single blanket policy with 3 split policies
-- SELECT is permissive (always use WHERE token_hash = $1 in app code).
-- INSERT and UPDATE are tenant-scoped (require business context).
-- ============================================================
DROP POLICY IF EXISTS tenant_isolation ON refresh_sessions;
DROP POLICY IF EXISTS refresh_read ON refresh_sessions;
DROP POLICY IF EXISTS refresh_insert ON refresh_sessions;
DROP POLICY IF EXISTS refresh_update ON refresh_sessions;

-- Permissive SELECT: app code always queries by unique token_hash index
CREATE POLICY refresh_read ON refresh_sessions
    FOR SELECT
    USING (true);

-- INSERT requires tenant context (called inside a tx where context is set)
CREATE POLICY refresh_insert ON refresh_sessions
    FOR INSERT
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- UPDATE requires tenant context (revocation sets context from found session)
CREATE POLICY refresh_update ON refresh_sessions
    FOR UPDATE
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid)
    WITH CHECK (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- ============================================================
-- audit_logs: replace single blanket policy with 2 split policies
-- INSERT enforces NOT NULL business_id (tenant events only).
-- Pre-auth events go to auth_events table, never to audit_logs.
-- ============================================================
DROP POLICY IF EXISTS tenant_isolation ON audit_logs;
DROP POLICY IF EXISTS audit_logs_read ON audit_logs;
DROP POLICY IF EXISTS audit_logs_insert ON audit_logs;

-- SELECT: tenant-scoped (can only read own business logs)
CREATE POLICY audit_logs_read ON audit_logs
    FOR SELECT
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- INSERT: requires non-NULL business_id matching current context
CREATE POLICY audit_logs_insert ON audit_logs
    FOR INSERT
    WITH CHECK (
        business_id IS NOT NULL
        AND business_id = nullif(current_setting('app.current_business_id', true), '')::uuid
    );

-- ============================================================
-- Explicit least-privilege grants to tracestack_app
-- Applied to all tables to ensure correct state regardless of
-- provisioning order relative to migration 0001.
-- ============================================================

-- Global identity tables (no RLS; SELECT+INSERT only; no UPDATE password)
GRANT SELECT, INSERT ON TABLE users TO tracestack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE businesses TO tracestack_app;

-- Permission catalog: read-only at runtime
GRANT SELECT ON TABLE permissions TO tracestack_app;

-- Tenant-owned tables
GRANT SELECT, INSERT, UPDATE ON TABLE locations TO tracestack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE business_memberships TO tracestack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE roles TO tracestack_app;
GRANT SELECT, INSERT, DELETE ON TABLE role_permissions TO tracestack_app;
GRANT SELECT, INSERT, DELETE ON TABLE membership_roles TO tracestack_app;
GRANT SELECT, INSERT, DELETE ON TABLE membership_locations TO tracestack_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE membership_permission_overrides TO tracestack_app;

-- Session and audit tables
GRANT SELECT, INSERT, UPDATE ON TABLE refresh_sessions TO tracestack_app;
GRANT SELECT, INSERT ON TABLE audit_logs TO tracestack_app;
GRANT SELECT, INSERT ON TABLE auth_events TO tracestack_app;
GRANT SELECT, INSERT, UPDATE ON TABLE selection_challenges TO tracestack_app;

-- Revoke access to migration history (tracestack_app must not read schema versions)
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = '_sqlx_migrations') THEN
        REVOKE ALL ON TABLE _sqlx_migrations FROM tracestack_app;
    END IF;
END $$;

-- ============================================================
-- Performance indexes
-- ============================================================

-- business_memberships: list_user_businesses queries by user_id
CREATE INDEX IF NOT EXISTS idx_business_memberships_user_id
    ON business_memberships (user_id);

-- refresh_sessions: revoke_family queries by family_id
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_family_id
    ON refresh_sessions (family_id);

-- refresh_sessions: partial index for non-revoked sessions
-- (expires_at cannot be in the predicate — now() is STABLE not IMMUTABLE)
CREATE INDEX IF NOT EXISTS idx_refresh_sessions_active
    ON refresh_sessions (user_id, business_id)
    WHERE revoked_at IS NULL;

-- audit_logs: tenant reads filter by business_id
CREATE INDEX IF NOT EXISTS idx_audit_logs_business_id
    ON audit_logs (business_id, created_at DESC);

-- audit_logs: future queries by actor
CREATE INDEX IF NOT EXISTS idx_audit_logs_actor
    ON audit_logs (actor_user_id)
    WHERE actor_user_id IS NOT NULL;

-- selection_challenges: cleanup on login scans by expires_at
CREATE INDEX IF NOT EXISTS idx_selection_challenges_expires_at
    ON selection_challenges (expires_at);
