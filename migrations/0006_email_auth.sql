-- Migration 0006: replace phone_number with email, add OTP tokens, add Google auth.
-- Requires: tracestack_migrator role.
-- !! DEV ONLY: deletes all users. Never run on production data. !!

-- Step 1: add new columns (nullable first so the ALTER succeeds on non-empty tables)
ALTER TABLE users ADD COLUMN email TEXT;
ALTER TABLE users ADD COLUMN email_verified_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN google_id TEXT;
-- NULL = Google-only account (no password). Safer than a "GOOGLE_AUTH" sentinel string.
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;

-- Step 2: DEV ONLY — clear test data before enforcing NOT NULL on email.
-- !! NEVER run this migration on a database with real user data. !!
DELETE FROM membership_roles;
DELETE FROM role_permissions;
DELETE FROM audit_logs;
DELETE FROM refresh_sessions;
DELETE FROM business_memberships;
DELETE FROM roles;
DELETE FROM businesses;
DELETE FROM users;
DELETE FROM auth_events;

-- Step 3: enforce email uniqueness, drop phone_number
ALTER TABLE users ALTER COLUMN email SET NOT NULL;
ALTER TABLE users ADD CONSTRAINT users_email_unique UNIQUE (email);
ALTER TABLE users DROP COLUMN phone_number;

-- Structural invariant: every account must have at least one auth method.
ALTER TABLE users ADD CONSTRAINT users_has_auth_method
    CHECK (password_hash IS NOT NULL OR google_id IS NOT NULL);

-- Index for Google ID lookups (OAuth sign-in; not covered by UNIQUE on email)
CREATE INDEX ON users (google_id) WHERE google_id IS NOT NULL;

-- Step 4: rename auth_events.phone_number -> email (JSONB metadata only change needed
-- since auth_events uses a JSONB metadata column; the column to rename is the named one)
ALTER TABLE auth_events RENAME COLUMN phone_number TO email;

-- Step 5: OTP tokens table
CREATE TABLE email_otp_tokens (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           TEXT NOT NULL,
    -- HMAC-SHA256(otp_code, OTP_HMAC_KEY) stored as hex.
    -- Rate-limiting + attempt lockout is the security model; argon2id is not needed here.
    otp_hash        TEXT NOT NULL,
    purpose         TEXT NOT NULL,          -- 'verify_registration' | 'password_reset'
    expires_at      TIMESTAMPTZ NOT NULL,
    used_at         TIMESTAMPTZ,
    attempt_count   INTEGER NOT NULL DEFAULT 0,  -- lockout at 5 failed attempts
    ip_address      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Only active (unused) tokens need fast lookup.
CREATE INDEX ON email_otp_tokens (email, purpose) WHERE used_at IS NULL;

-- Step 6: DB function to revoke all sessions for a user (bypasses RLS for password reset)
CREATE OR REPLACE FUNCTION revoke_all_user_sessions(p_user_id UUID)
RETURNS void LANGUAGE sql SECURITY DEFINER AS $$
    UPDATE refresh_sessions
    SET revoked_at = now()
    WHERE user_id = p_user_id AND revoked_at IS NULL;
$$;

-- Step 7: grants
-- Allow app to read the new columns and update auth-method columns
GRANT SELECT (id, email, full_name, password_hash, is_active,
              email_verified_at, google_id) ON users TO tracestack_app;
GRANT UPDATE (password_hash, google_id, email_verified_at) ON users TO tracestack_app;
GRANT SELECT, INSERT, UPDATE ON email_otp_tokens TO tracestack_app;
GRANT EXECUTE ON FUNCTION revoke_all_user_sessions TO tracestack_app;

-- Maintenance: run weekly via cron job or tracestack_migrator:
-- DELETE FROM email_otp_tokens WHERE created_at < NOW() - INTERVAL '7 days';
