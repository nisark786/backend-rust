-- 0001_auth_and_rbac.sql
-- Multi-tenant Authentication, Multi-Owner, Custom RBAC, Per-Location Scope & PostgreSQL RLS.
-- Login identifier: normalized E.164 mobile number + Argon2id password.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Businesses (Tenants)
CREATE TABLE businesses (
    id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name       TEXT NOT NULL,
    currency   CHAR(3) NOT NULL DEFAULT 'INR',
    is_active  BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 2. Locations (Factory, Godown, Outlet, Vehicle)
CREATE TABLE locations (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_id UUID NOT NULL REFERENCES businesses(id),
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL CHECK (kind IN ('factory', 'godown', 'outlet', 'vehicle')),
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (business_id, id)
);

-- 3. Global User Identities (mobile number login; email optional)
CREATE TABLE users (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    phone_number  TEXT NOT NULL UNIQUE,
    email         TEXT,
    full_name     TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (phone_number ~ '^\+[0-9]{8,15}$')
);

-- 4. Business Memberships (supports multiple owners & multi-business users)
CREATE TABLE business_memberships (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_id   UUID NOT NULL REFERENCES businesses(id),
    user_id       UUID NOT NULL REFERENCES users(id),
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    all_locations BOOLEAN NOT NULL DEFAULT FALSE,
    auth_version  INTEGER NOT NULL DEFAULT 1,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (business_id, user_id),
    UNIQUE (business_id, id)
);

-- 5. Global Permission Catalog
CREATE TABLE permissions (
    key         TEXT PRIMARY KEY,
    module      TEXT NOT NULL,
    description TEXT NOT NULL
);

INSERT INTO permissions (key, module, description) VALUES
    ('business.settings:manage', 'business', 'Update business settings'),
    ('locations:read', 'locations', 'View locations'),
    ('locations:manage', 'locations', 'Create, update, or deactivate locations'),
    ('roles:read', 'rbac', 'View roles and permissions'),
    ('roles:manage', 'rbac', 'Create and edit custom roles'),
    ('members:read', 'rbac', 'View business members'),
    ('members:manage', 'rbac', 'Invite, update, or deactivate members'),
    ('inventory.stock:read', 'inventory', 'View stock balances and movements'),
    ('inventory.stock:create', 'inventory', 'Add stock entries or receipts'),
    ('inventory.stock:update', 'inventory', 'Edit draft stock records or adjust stock'),
    ('inventory.stock:delete', 'inventory', 'Delete or reverse draft stock entries'),
    ('production.batch:read', 'production', 'View production batches'),
    ('production.batch:manage', 'production', 'Create and complete production batches'),
    ('orders:read', 'sales', 'View wholesale orders'),
    ('orders:manage', 'sales', 'Create and manage wholesale orders'),
    ('credit:override', 'finance', 'Approve credit limit or overdue holds'),
    ('payments:record', 'finance', 'Record customer payments and handovers'),
    ('settlement:approve', 'finance', 'Approve daily trip and cash close'),
    ('audit:read', 'audit', 'View security and change audit logs');

-- 6. Roles (per business; Owners can create custom roles)
CREATE TABLE roles (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_id UUID NOT NULL REFERENCES businesses(id),
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    is_owner    BOOLEAN NOT NULL DEFAULT FALSE,
    is_system   BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (business_id, name),
    UNIQUE (business_id, id)
);

-- 7. Role -> Permission mappings (composite tenant-safe FK)
CREATE TABLE role_permissions (
    business_id    UUID NOT NULL,
    role_id        UUID NOT NULL,
    permission_key TEXT NOT NULL REFERENCES permissions(key),
    PRIMARY KEY (role_id, permission_key),
    FOREIGN KEY (business_id, role_id) REFERENCES roles(business_id, id) ON DELETE CASCADE
);

-- 8. Membership -> Role mappings
CREATE TABLE membership_roles (
    business_id   UUID NOT NULL,
    membership_id UUID NOT NULL,
    role_id       UUID NOT NULL,
    PRIMARY KEY (membership_id, role_id),
    FOREIGN KEY (business_id, membership_id) REFERENCES business_memberships(business_id, id) ON DELETE CASCADE,
    FOREIGN KEY (business_id, role_id) REFERENCES roles(business_id, id) ON DELETE CASCADE
);

-- 9. Membership -> Location scope (used when all_locations = FALSE)
CREATE TABLE membership_locations (
    business_id   UUID NOT NULL,
    membership_id UUID NOT NULL,
    location_id   UUID NOT NULL,
    PRIMARY KEY (membership_id, location_id),
    FOREIGN KEY (business_id, membership_id) REFERENCES business_memberships(business_id, id) ON DELETE CASCADE,
    FOREIGN KEY (business_id, location_id) REFERENCES locations(business_id, id) ON DELETE CASCADE
);

-- 10. Per-user permission overrides (DENY always wins)
CREATE TABLE membership_permission_overrides (
    business_id    UUID NOT NULL,
    membership_id  UUID NOT NULL,
    permission_key TEXT NOT NULL REFERENCES permissions(key),
    effect         TEXT NOT NULL CHECK (effect IN ('allow', 'deny')),
    reason         TEXT NOT NULL,
    PRIMARY KEY (membership_id, permission_key),
    FOREIGN KEY (business_id, membership_id) REFERENCES business_memberships(business_id, id) ON DELETE CASCADE
);

-- 11. Rotating Refresh Tokens (SHA-256 hash only)
CREATE TABLE refresh_sessions (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id        UUID NOT NULL REFERENCES users(id),
    business_id    UUID NOT NULL REFERENCES businesses(id),
    family_id      UUID NOT NULL,
    token_hash     TEXT NOT NULL UNIQUE,
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    replaced_by_id UUID REFERENCES refresh_sessions(id),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 12. Security Audit Log (append-only)
CREATE TABLE audit_logs (
    id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    business_id   UUID,
    actor_user_id UUID,
    action        TEXT NOT NULL,
    target_type   TEXT,
    target_id     UUID,
    metadata      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- PostgreSQL Row-Level Security (RLS) for every tenant-owned table.
-- Runtime app MUST connect as a non-superuser role and execute:
--   SELECT set_config('app.current_business_id', $1, true);
DO $$
DECLARE
    tbl TEXT;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'locations',
        'business_memberships',
        'roles',
        'role_permissions',
        'membership_roles',
        'membership_locations',
        'membership_permission_overrides',
        'refresh_sessions',
        'audit_logs'
    ]
    LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', tbl);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', tbl);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON %I
             USING (business_id = current_setting(''app.current_business_id'', true)::uuid)
             WITH CHECK (business_id = current_setting(''app.current_business_id'', true)::uuid)',
            tbl
        );
    END LOOP;
END $$;
