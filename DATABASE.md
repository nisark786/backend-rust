# Database Architecture

## Roles

| Role | Login | BYPASSRLS | Purpose |
|------|-------|-----------|---------|
| `tracestack_owner` | No | No | Owns all schema objects |
| `tracestack_migrator` | Yes | No | Applies migrations; member of owner + auth_fn + app |
| `tracestack_app` | Yes | No | Runtime application role; subject to all RLS policies |
| `tracestack_auth_fn` | No | No | Owns SECURITY DEFINER functions; never granted to `tracestack_app` |

`tracestack_migrator` is a member of `tracestack_auth_fn` to allow
`ALTER FUNCTION ... OWNER TO tracestack_auth_fn` in migrations.
`tracestack_app` is NOT a member of `tracestack_auth_fn` — it cannot
gain the function owner's elevated privileges.

## Row-Level Security Model

All tables in the public schema use `FORCE ROW LEVEL SECURITY`. This applies
even to the table owner. `tracestack_app` never has BYPASSRLS.

### GUC Context Variables

Two PostgreSQL session-local variables drive all RLS policies:

| Variable | Type | Set by |
|----------|------|--------|
| `app.current_business_id` | TEXT (UUID string) | Infra repos, per transaction |
| `app.current_user_id` | TEXT (UUID string) | Infra repos, per transaction |

Both must be set via `set_config('<var>', '<value>', true)` with `is_local = true`
(third argument `true`) so they are scoped to the current transaction and are
automatically cleared on commit or rollback.

### Two-Phase Context Model

The application enforces strict context phase separation:

**Tenant phase** — `app.current_business_id` set, `app.current_user_id` NOT set:
- `tenant_isolation` policy on `business_memberships` fires
- `refresh_tenant_select` policy on `refresh_sessions` fires
- Used in: membership check, permissions query, session rotation, session creation

**User phase** — `app.current_user_id` set, `app.current_business_id` NOT set:
- `user_businesses_select` policy on `business_memberships` fires
- Used in: listing a user's available businesses (`me` endpoint, Transaction 2)

Setting both variables simultaneously is a policy violation and must not occur.
The `user_businesses_select` policy explicitly enforces this:
```sql
USING (
    user_id = nullif(current_setting('app.current_user_id', true), '')::uuid
    AND nullif(current_setting('app.current_business_id', true), '') IS NULL
)
```

## Table Policies

### `business_memberships`

| Policy | Command | Role | Condition |
|--------|---------|------|-----------|
| `tenant_isolation` | SELECT | `tracestack_app` | `business_id = current_business_id GUC` |
| `tenant_insert` | INSERT | `tracestack_app` | `business_id = current_business_id GUC` (WITH CHECK) |
| `user_businesses_select` | SELECT | `tracestack_app` | `user_id = current_user_id GUC` AND no business context |

### `refresh_sessions`

| Policy | Command | Role | Condition |
|--------|---------|------|-----------|
| `refresh_fn_lookup` | SELECT | `tracestack_auth_fn` | `true` (all rows) |
| `refresh_tenant_select` | SELECT | `tracestack_app` | `business_id = current_business_id GUC` |
| `refresh_insert` | INSERT | `tracestack_app` | `business_id = current_business_id GUC` (WITH CHECK) |
| `refresh_update` | UPDATE | `tracestack_app` | `business_id = current_business_id GUC` |

`tracestack_app` does NOT have an unrestricted SELECT on `refresh_sessions`.
Lookup by token hash is performed via the `resolve_refresh_session(TEXT)` function.

### `auth_events`

| Privilege | Role |
|-----------|------|
| INSERT | `tracestack_app` |
| SELECT | Revoked from `tracestack_app` |

Auth events are append-only for the runtime role.

### `businesses`

| Privilege | Role |
|-----------|------|
| SELECT | `tracestack_app` |
| INSERT | `tracestack_app` |
| UPDATE | Revoked from `tracestack_app` (migration 0003) |

## SECURITY DEFINER Function: `resolve_refresh_session`

```sql
CREATE OR REPLACE FUNCTION public.resolve_refresh_session(p_hash TEXT)
RETURNS TABLE (
    id UUID, user_id UUID, business_id UUID, family_id UUID,
    token_hash TEXT, expires_at TIMESTAMPTZ, revoked_at TIMESTAMPTZ,
    replaced_by_id UUID
)
SECURITY DEFINER
SET search_path = public, pg_catalog
LANGUAGE sql STABLE;
ALTER FUNCTION public.resolve_refresh_session(TEXT) OWNER TO tracestack_auth_fn;
REVOKE EXECUTE ON FUNCTION public.resolve_refresh_session(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.resolve_refresh_session(TEXT) TO tracestack_app;
```

The function executes as `tracestack_auth_fn` (via SECURITY DEFINER), which
has the `refresh_fn_lookup` policy granting unrestricted SELECT on
`refresh_sessions`. `tracestack_app` calls the function with EXECUTE privilege
but cannot issue a direct unrestricted SELECT on the table.

`search_path` is pinned to `public, pg_catalog` to prevent search_path injection.

## `selection_challenges` Cleanup

The `issue_challenge()` repository method does NOT delete expired challenges.
`tracestack_app` does not and must not have DELETE on `selection_challenges`.

Expired challenges must be purged by a maintenance job running as
`tracestack_migrator`:

```sql
-- Run as tracestack_migrator (cron / scheduled maintenance)
DELETE FROM selection_challenges
WHERE expires_at < now() - interval '1 hour';
```

## Migrations

Migrations are applied by `tracestack_migrator` using SQLx's built-in migrator.
The runtime role `tracestack_app` has no access to `_sqlx_migrations`.

| File | Description |
|------|-------------|
| `0001_auth_and_rbac.sql` | Schema: users, businesses, memberships, roles, permissions, audit_logs, refresh_sessions |
| `0002_rls_and_access_control.sql` | RLS policies and initial grants |
| `0003_foundation_database_corrections.sql` | SECURITY DEFINER function, restricted refresh reads, permission corrections |

## Integration Tests

Located at `crates/infra/tests/integration.rs`.

Gated behind the `postgres-integration-tests` Cargo feature. Tests will
**fail** (not silently pass) when `DATABASE_URL_TEST` is unset.

```powershell
# From backend/
$env:DATABASE_URL_TEST = "postgres://postgres:pass@localhost/tracestack_test"
cargo test -p infra --features postgres-integration-tests -- --test-threads=4
```

Prerequisites:
- Migrations 0001, 0002, and 0003 applied to `tracestack_test`
- All four roles created (`db/provision.sql`)
- `DATABASE_URL_TEST` points to a **superuser** connection (needed for seeding RLS-protected tables)
