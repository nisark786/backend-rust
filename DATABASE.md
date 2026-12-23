# Database setup and verification

Use a dedicated PostgreSQL database. The runtime login must never own the schema or inherit a privileged role. Configure passwords or external authentication in your environment. Keep credentials out of Git.

## Install or upgrade

Back up the database and pause application traffic during migration. Run these steps against the same database. Use an administrator for provisioning and the separate migrator login for SQLx. Use SQLx CLI 0.8 with PostgreSQL support.

1. Run `psql -X -v ON_ERROR_STOP=1 "$ADMIN_URL" -f db/provision.sql`. This creates missing roles and pgcrypto, adopts known application tables, and restricts public schema creation. Review existing ownership first. This script assumes a dedicated database.
2. Configure the login credentials for newly created roles through your deployment tooling.
3. Run `DATABASE_URL="$MIGRATOR_URL" sqlx migrate run` from the repository root. Keep migrations 0001–0003 unchanged. Complete through 0004 before starting the new binary.
4. Always run `psql -X -v ON_ERROR_STOP=1 "$ADMIN_URL" -f db/finish_provision.sql`, including on failure. This removes temporary schema creation permission used when 0003 transfers the resolver function. Re-run provisioning before retrying an incomplete installation.
5. Verify `DATABASE_URL="$MIGRATOR_URL" sqlx migrate info` and check ownership and grants before restoring service with `DATABASE_URL` set to the application login. A connectivity probe alone cannot verify schema compatibility.

Migration 0004 restores column grants required for session creation, rotation, and revocation. It leaves existing data, including historical global audit records, in place. Tenant audit policies exclude rows without a business ID. If migration fails, keep traffic paused, inspect the migration state, correct the cause and retry. Restore a verified backup with its matching application version if rollback is necessary.

## Access boundaries

| Role | Responsibility |
|---|---|
| tracestack_owner | Non-login owner of application tables and SQLx history |
| tracestack_migrator | Schema changes and controlled maintenance. Member of owner and function owner |
| tracestack_auth_fn | Non-login owner of the session resolver. Has a dedicated refresh read policy |
| tracestack_app | Restricted runtime login. No privileged memberships or schema creation |

| Object | Runtime access |
|---|---|
| users, businesses | Global lookup and registration via SELECT and INSERT |
| permissions | Read only |
| business_memberships | Tenant reads and writes. Discovery reads require the user context and no active business context |
| roles, locations and permission mappings | Tenant policies and operation-specific grants from 0002 |
| refresh_sessions | Tenant INSERT, selected columns for reads and UPDATE of revocation and replacement fields only |
| public.resolve_refresh_session(text) | Resolve one submitted hash before selecting a tenant |
| selection_challenges | SELECT, INSERT and UPDATE. No runtime DELETE |
| auth_events | INSERT only |
| audit_logs | Tenant SELECT and INSERT. No changes to existing history |
| _sqlx_migrations | No runtime access |

Business discovery sets transaction-local `app.current_user_id` after authenticating the user. Tenant operations set `app.current_business_id` after validating the applicable identity and membership. The backend is trusted to supply these settings. PostgreSQL filters rows based on them. They are not independent identity credentials. Keep all dependent statements on the same transaction and connection. Session restoration uses separate transactions for tenant details and discovery.

The resolver runs with a fixed search path and a schema-qualified table. Direct token hash reads remain unavailable to the app. A session lookup alone does not validate activity, expiry or authorization.

Schedule this cleanup under the maintenance identity (migrator) outside login requests. Expiration is enforced during challenge consumption.

```sql
DELETE FROM public.selection_challenges
WHERE expires_at < now() - interval '1 hour';
```

## Disposable verification

Run `bash db/check-foundation.sh` with Docker, OpenSSL, Bash, Rust and SQLx CLI installed. It creates a temporary PostgreSQL 17 container on loopback, tests a fresh database and a seeded upgrade from 0002, and removes the container on exit. It does not use your development database.

The runner sets `DATABASE_URL_TEST` for fixtures and `DATABASE_URL_TEST_APP` for a separate runtime connection pool, both targeting the same disposable database ending in `_test`. It installs a test-only audit failure constraint for a single opted-in connection. Never install this constraint in application environments. The integration target deliberately fails when configuration is missing.

```bash
cargo test --locked --workspace
bash db/check-foundation.sh
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo fmt --all -- --check
```

The default test command excludes the feature-gated database target. The script enables it explicitly. Tests exercise SQL policies and Rust persistence implementations. HTTP and browser workflows require separate verification.
