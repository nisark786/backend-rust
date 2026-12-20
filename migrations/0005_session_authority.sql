-- One family survives rotation and business changes. A null deadline marks
-- a pre-upgrade session, which can only live through its original expiry.
ALTER TABLE public.refresh_sessions ADD COLUMN absolute_deadline timestamptz;
GRANT SELECT (absolute_deadline) ON public.refresh_sessions TO tracestack_app;

-- Logout may be racing a switch. Resolve the current business for this
-- authenticated family before setting the tenant context for revocation.
CREATE POLICY logout_family_lookup ON public.refresh_sessions FOR SELECT TO tracestack_app
USING (nullif(current_setting('app.current_business_id',true),'') IS NULL
    AND family_id = nullif(current_setting('app.logout_family',true),'')::uuid
    AND user_id = nullif(current_setting('app.logout_user',true),'')::uuid);

-- Bump affected memberships on edits from every writer. Tenant writers
-- already require a transaction-local business context.
CREATE FUNCTION public.bump_access_version() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF TG_TABLE_NAME = 'business_memberships' THEN
        IF (OLD.is_active, OLD.all_locations) IS DISTINCT FROM (NEW.is_active, NEW.all_locations) THEN
            NEW.auth_version := OLD.auth_version + 1;
        END IF;
        RETURN NEW;
    END IF;
    IF TG_TABLE_NAME IN ('role_permissions','roles') THEN
        UPDATE public.business_memberships m SET auth_version = auth_version + 1
        WHERE EXISTS (
          SELECT FROM public.membership_roles mr
          WHERE mr.membership_id = m.id AND mr.business_id=m.business_id
          AND mr.role_id IN (coalesce(to_jsonb(OLD)->>'role_id',to_jsonb(OLD)->>'id')::uuid,
                             coalesce(to_jsonb(NEW)->>'role_id',to_jsonb(NEW)->>'id')::uuid)
        );
    ELSE
        UPDATE public.business_memberships SET auth_version = auth_version + 1
        WHERE id IN (OLD.membership_id, NEW.membership_id);
    END IF;
    RETURN NULL;
END $$;
CREATE TRIGGER access_changed BEFORE UPDATE OF is_active, all_locations ON public.business_memberships
FOR EACH ROW EXECUTE FUNCTION public.bump_access_version();
CREATE TRIGGER access_changed AFTER UPDATE OF is_owner ON public.roles
FOR EACH ROW EXECUTE FUNCTION public.bump_access_version();
DO $$
DECLARE rel text;
BEGIN
    FOREACH rel IN ARRAY ARRAY['role_permissions','membership_roles','membership_locations','membership_permission_overrides']
    LOOP
        EXECUTE format('CREATE TRIGGER access_changed AFTER INSERT OR UPDATE OR DELETE ON public.%I
            FOR EACH ROW EXECUTE FUNCTION public.bump_access_version()',rel);
    END LOOP;
END $$;
ALTER FUNCTION public.bump_access_version() OWNER TO tracestack_owner;
REVOKE ALL ON FUNCTION public.bump_access_version() FROM PUBLIC;
