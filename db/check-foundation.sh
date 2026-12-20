#!/usr/bin/env bash
# Runs exclusively against an ephemeral PostgreSQL container, never DATABASE_URL.
set -euo pipefail
cd "$(dirname "$0")/.."
for tool in docker sqlx cargo openssl; do command -v "$tool" >/dev/null; done
tmp=$(mktemp -d)
secret=$(openssl rand -hex 24)
cid=""
cleanup() {
    if [[ -n "$cid" ]]; then docker rm -f "$cid" >/dev/null; fi
    rm -rf "$tmp"
}
trap cleanup EXIT
cid=$(docker run -d --rm -e POSTGRES_PASSWORD="$secret" -p 127.0.0.1::5432 postgres:17)
port=$(docker port "$cid" 5432/tcp | head -1 | cut -d: -f2)
for _ in {1..60}; do
    if docker exec "$cid" pg_isready -h 127.0.0.1 -U postgres >/dev/null; then break; fi
    sleep 1
done
admin() {
    docker exec -i "$cid" psql -X -v ON_ERROR_STOP=1 -U postgres -d "$db" "$@"
}
cp migrations/000{1,2}_*.sql "$tmp/"
for db in clean_test upgrade_test; do
    docker exec "$cid" createdb -U postgres "$db"
    admin < db/provision.sql
    admin <<SQL
ALTER ROLE tracestack_migrator PASSWORD '$secret';
ALTER ROLE tracestack_app PASSWORD '$secret';
SQL
    addr="127.0.0.1:$port/$db"
    export DATABASE_URL_TEST="postgres://postgres:$secret@$addr"
    export DATABASE_URL_TEST_APP="postgres://tracestack_app:$secret@$addr"
    migrator="postgres://tracestack_migrator:$secret@$addr"
    if [[ "$db" == upgrade_test ]]; then
        DATABASE_URL="$migrator" sqlx migrate run --source "$tmp"
        admin <<'SQL'
INSERT INTO users(phone_number,full_name,password_hash)
VALUES ('+918000000001','Upgrade','fixture') RETURNING id AS uid \gset
INSERT INTO businesses(name) VALUES ('Upgrade') RETURNING id AS bid \gset
INSERT INTO business_memberships(user_id,business_id) VALUES (:'uid',:'bid');
INSERT INTO refresh_sessions(user_id,business_id,family_id,token_hash,expires_at)
VALUES (:'uid',:'bid',gen_random_uuid(),'legacy',now()+interval '1 day');
INSERT INTO audit_logs(action) VALUES ('legacy.global');
INSERT INTO selection_challenges(user_id,challenge_hash,expires_at)
VALUES (:'uid','legacy',now()+interval '5 minutes');
SQL
        admin < db/provision.sql
    fi
    DATABASE_URL="$migrator" sqlx migrate run
    admin < db/finish_provision.sql
    DATABASE_URL="$migrator" sqlx migrate run
    admin <<'SQL'
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_tables WHERE schemaname='public'
               AND tablename IN ('users','businesses','refresh_sessions','_sqlx_migrations',
                                 'audit_logs','business_memberships','selection_challenges')
               AND tableowner <> 'tracestack_owner')
       OR has_schema_privilege('tracestack_auth_fn','public','CREATE')
       OR has_column_privilege('tracestack_app','refresh_sessions','token_hash','SELECT')
       OR NOT has_column_privilege('tracestack_app','refresh_sessions','id','SELECT')
       OR NOT EXISTS (SELECT FROM pg_proc WHERE oid='public.resolve_refresh_session(text)'::regprocedure
                      AND proowner='tracestack_auth_fn'::regrole AND prosecdef) THEN
        RAISE EXCEPTION 'incorrect object ownership or runtime privileges';
    END IF;
    IF current_database()='upgrade_test' AND (
        NOT EXISTS (SELECT FROM refresh_sessions s JOIN business_memberships m
                    USING(user_id,business_id) JOIN selection_challenges c USING(user_id)
                    WHERE s.token_hash='legacy' AND c.challenge_hash='legacy')
        OR NOT EXISTS (SELECT FROM audit_logs WHERE action='legacy.global' AND business_id IS NULL)
    ) THEN RAISE EXCEPTION 'upgrade lost fixture data'; END IF;
END $$;

-- Only installed in these disposable databases. One isolated test connection
-- opts in to rejecting the last write of the registration transaction.
ALTER TABLE audit_logs ADD CONSTRAINT test_audit_failure
CHECK (current_setting('test.reject_audit',true) IS DISTINCT FROM 'yes');
SQL
    cargo test --locked -p infra --features postgres-integration-tests --test integration -- --test-threads=4
done
