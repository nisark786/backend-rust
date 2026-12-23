-- 0003_foundation_database_corrections.sql
-- Foundation stabilisation: correct database permissions, RLS policies,
-- and authentication bootstrap mechanisms.
--
-- Prerequisites:
--   - Migration 0001 applied (schema created)
--   - Migration 0002 applied (initial RLS policies and grants)
--   - db/provision.sql run (tracestack_owner, tracestack_migrator,
--     tracestack_app, tracestack_auth_fn roles exist)
--
-- Deployment order:
--   1. Run db/provision.sql (superuser, once per environment)
--   2. Run sqlx migrate run (tracestack_migrator)
--   3. Restart application binary
--
-- Recovery: this migration is forward-only. To roll back, restore from
-- a database backup taken before this migration was applied.

-- ============================================================
-- Guard: fail fast if required roles are missing
-- ============================================================
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracestack_app') THEN
        RAISE EXCEPTION 'Role tracestack_app not found. Run db/provision.sql first.';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tracestack_auth_fn') THEN
        RAISE EXCEPTION 'Role tracestack_auth_fn not found. Run db/provision.sql first.';
    END IF;
END $$;

-- ============================================================
-- Task 1: selection_challenges — verify no DELETE privilege
-- (cleanup DELETE was removed from application code; no grant needed)
-- ============================================================
-- Confirm: tracestack_app does NOT have DELETE on selection_challenges.
-- Migration 0002 granted only SELECT, INSERT, UPDATE. No change needed here.
-- Maintenance cleanup is performed by tracestack_migrator:
--   DELETE FROM selection_challenges WHERE expires_at < now() - interval '1 hour';

-- ============================================================
-- Task 2: Restricted refresh session resolution
--
-- Replace the permissive 'refresh_read' policy (USING (true) for all
-- tracestack_app reads) with a SECURITY DEFINER function owned by
-- tracestack_auth_fn. tracestack_app executes the function; it no
-- longer has unrestricted direct SELECT on refresh_sessions.
--
-- Preserved operations:
--   - SELECT via function: resolve_refresh_session(token_hash)
--   - SELECT FOR UPDATE with business context (rotation, see refresh_tenant_select)
--   - INSERT with business context (refresh_insert)
--   - UPDATE with business context (refresh_update)
--   - INSERT RETURNING with business context (uses refresh_tenant_select for RETURNING)
-- ============================================================

-- Grant SELECT on refresh_sessions to the function owner role (not to tracestack_app).
-- tracestack_auth_fn has no BYPASSRLS; it accesses via its own policy (refresh_fn_lookup).
GRANT SELECT ON TABLE refresh_sessions TO tracestack_auth_fn;

-- Policy: tracestack_auth_fn can SELECT any refresh session row (narrowed by function WHERE clause).
-- tracestack_app is NOT listed in this policy; only the function owner can use it.
DROP POLICY IF EXISTS refresh_fn_lookup ON refresh_sessions;
CREATE POLICY refresh_fn_lookup ON refresh_sessions
    FOR SELECT
    TO tracestack_auth_fn
    USING (true);

-- Drop the old permissive read policy that gave tracestack_app unrestricted SELECT.
DROP POLICY IF EXISTS refresh_read ON refresh_sessions;

-- New tenant-scoped SELECT policy for tracestack_app:
-- Required by SELECT FOR UPDATE in token rotation and by INSERT RETURNING.
-- Application code always sets app.current_business_id before these operations.
DROP POLICY IF EXISTS refresh_tenant_select ON refresh_sessions;
CREATE POLICY refresh_tenant_select ON refresh_sessions
    FOR SELECT
    TO tracestack_app
    USING (business_id = nullif(current_setting('app.current_business_id', true), '')::uuid);

-- Revoke direct SELECT on refresh_sessions from tracestack_app.
-- Application reads go through resolve_refresh_session(); tenant-scoped
-- operations (rotation, INSERT RETURNING) use refresh_tenant_select.
REVOKE SELECT ON TABLE refresh_sessions FROM tracestack_app;
-- Re-grant only via the policies above (tracestack_app still has INSERT+UPDATE from 0002).

-- SECURITY DEFINER function: narrowly resolves one session by token hash.
-- Owned by tracestack_auth_fn (which has the refresh_fn_lookup SELECT policy).
-- Fixed search_path prevents search_path injection attacks.
-- Returns only the columns required by RefreshSessionRow in the application.
CREATE OR REPLACE FUNCTION public.resolve_refresh_session(p_token_hash TEXT)
RETURNS TABLE (
    id              UUID,
    user_id         UUID,
    business_id     UUID,
    family_id       UUID,
    token_hash      TEXT,
    expires_at      TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    replaced_by_id  UUID
)
SECURITY DEFINER
SET search_path = public, pg_catalog
LANGUAGE sql
STABLE
AS $$
    SELECT id, user_id, business_id, family_id, token_hash, expires_at, revoked_at, replaced_by_id
    FROM public.refresh_sessions
    WHERE token_hash = p_token_hash;
$$;

-- Transfer ownership to tracestack_auth_fn so the function runs as that role.
-- tracestack_migrator is a member of tracestack_auth_fn (see provision.sql),
-- which allows this ownership transfer.
ALTER FUNCTION public.resolve_refresh_session(TEXT) OWNER TO tracestack_auth_fn;

-- Lock down execution: only tracestack_app may call this function.
REVOKE EXECUTE ON FUNCTION public.resolve_refresh_session(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_refresh_session(TEXT) TO tracestack_app;

-- ============================================================
-- Task 3: Membership discovery isolation
--
-- The existing user_businesses_select policy allows user_id-based SELECT
-- regardless of whether a business context is also active. When both
-- contexts are set, the OR of the two policies would expand visibility
-- beyond the active tenant boundary.
--
-- Fix: narrow user_businesses_select to apply only when NO business
-- context is active. The business-scoped query phase sets only
-- app.current_business_id. The user-scoped query phase sets only
-- app.current_user_id. The two phases always run in separate transactions.
-- ============================================================
DROP POLICY IF EXISTS user_businesses_select ON business_memberships;
CREATE POLICY user_businesses_select ON business_memberships
    FOR SELECT
    USING (
        user_id = nullif(current_setting('app.current_user_id', true), '')::uuid
        AND nullif(current_setting('app.current_business_id', true), '') IS NULL
    );

-- ============================================================
-- Task 4: businesses table — revoke unnecessary UPDATE privilege
--
-- No application code currently performs UPDATE on the businesses table.
-- Registration only INSERTs; all other operations SELECT by id.
-- Revoking UPDATE removes an unnecessary mutation surface.
-- ============================================================
REVOKE UPDATE ON TABLE businesses FROM tracestack_app;

-- ============================================================
-- Task 5: auth_events — make insert-only for runtime role
--
-- Global authentication events are append-only audit records.
-- The runtime application role does not need to read them.
-- Revoke SELECT; preserve INSERT.
-- ============================================================
REVOKE SELECT ON TABLE auth_events FROM tracestack_app;
