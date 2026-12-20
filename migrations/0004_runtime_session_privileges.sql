-- 0003 revoked table SELECT. RLS filters rows but does not supply the
-- column privileges needed for RETURNING, row locking and UPDATE predicates.
-- Keep the hash inaccessible through direct table reads.
REVOKE SELECT, UPDATE ON public.refresh_sessions FROM tracestack_app;
GRANT SELECT (id, user_id, business_id, family_id, expires_at, revoked_at)
    ON public.refresh_sessions TO tracestack_app;
GRANT UPDATE (revoked_at, replaced_by_id)
    ON public.refresh_sessions TO tracestack_app;

-- Force built-ins first. The function body qualifies public.refresh_sessions.
ALTER FUNCTION public.resolve_refresh_session(text)
    SET search_path = pg_catalog, pg_temp;
REVOKE ALL ON FUNCTION public.resolve_refresh_session(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_refresh_session(text) TO tracestack_app;

REVOKE DELETE ON public.selection_challenges FROM tracestack_app;
REVOKE SELECT, UPDATE, DELETE ON public.auth_events FROM tracestack_app;
REVOKE UPDATE, DELETE ON public.audit_logs FROM tracestack_app;
REVOKE UPDATE, DELETE ON public.businesses FROM tracestack_app;

-- Normalize ownership for fresh installs and upgrades. Migration runs as
-- tracestack_migrator, a member of the non-login object owner.
DO $$
DECLARE
    obj text;
BEGIN
    FOREACH obj IN ARRAY ARRAY[
        'businesses', 'locations', 'users', 'business_memberships', 'permissions',
        'roles', 'role_permissions', 'membership_roles', 'membership_locations',
        'membership_permission_overrides', 'refresh_sessions', 'audit_logs',
        'auth_events', 'selection_challenges'
    ] LOOP
        EXECUTE format('ALTER TABLE public.%I OWNER TO tracestack_owner', obj);
    END LOOP;
    IF to_regclass('public._sqlx_migrations') IS NOT NULL THEN
        ALTER TABLE public._sqlx_migrations OWNER TO tracestack_owner;
        REVOKE ALL ON public._sqlx_migrations FROM tracestack_app;
    END IF;
END $$;
