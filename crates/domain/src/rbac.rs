//! Pure authentication identifiers and deny-by-default RBAC policy evaluation.
//!
//! Zero I/O dependencies so every authorization invariant is unit-testable directly.

use std::collections::{HashMap, HashSet};
use std::fmt;

/// Errors raised by pure identity or authorization checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacError {
    InvalidEmail(&'static str),
}

impl fmt::Display for RbacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail(reason) => write!(f, "invalid email: {reason}"),
        }
    }
}

impl std::error::Error for RbacError {}

/// Normalized email address (lowercase, max 254 chars).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    /// Trims whitespace, lowercases, and validates basic format.
    pub fn parse(raw: &str) -> Result<Self, RbacError> {
        let normalized = raw.trim().to_lowercase();
        if normalized.is_empty() {
            return Err(RbacError::InvalidEmail("must not be empty"));
        }
        if normalized.len() > 254 {
            return Err(RbacError::InvalidEmail("must not exceed 254 characters"));
        }
        if !normalized.contains('@') {
            return Err(RbacError::InvalidEmail("must contain '@'"));
        }
        let parts: Vec<&str> = normalized.splitn(2, '@').collect();
        if parts[0].is_empty() {
            return Err(RbacError::InvalidEmail("local part must not be empty"));
        }
        if parts[1].is_empty() || !parts[1].contains('.') {
            return Err(RbacError::InvalidEmail("domain part is invalid"));
        }
        Ok(Self(normalized))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Per-user exception overriding role grants. `Deny` always wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverrideEffect {
    Allow,
    Deny,
}

/// Outcome of a permission check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccessDecision {
    Allow,
    Deny,
}

/// Effective permissions and scope loaded for a single business membership.
#[derive(Debug, Clone)]
pub struct AccessPolicy {
    pub is_active: bool,
    pub is_owner: bool,
    pub all_locations: bool,
    pub allowed_locations: HashSet<String>,
    pub role_permissions: HashSet<String>,
    pub overrides: HashMap<String, OverrideEffect>,
}

/// Evaluates whether `policy` may perform `permission` (optionally on `target_location_id`).
///
/// Order:
/// 1. Inactive membership -> Deny
/// 2. Location check (when `target_location_id` is `Some`) -> Deny if not scoped
/// 3. Explicit `Deny` override -> Deny (always wins)
/// 4. System `Owner` role -> Allow
/// 5. Explicit `Allow` override or role grant -> Allow
/// 6. Otherwise -> Deny (deny by default)
pub fn evaluate_permission(
    policy: &AccessPolicy,
    permission: &str,
    target_location_id: Option<&str>,
) -> AccessDecision {
    if !policy.is_active {
        return AccessDecision::Deny;
    }

    if let Some(loc_id) = target_location_id
        && !policy.all_locations
        && !policy.allowed_locations.contains(loc_id)
    {
        return AccessDecision::Deny;
    }

    if let Some(OverrideEffect::Deny) = policy.overrides.get(permission) {
        return AccessDecision::Deny;
    }

    if policy.is_owner {
        return AccessDecision::Allow;
    }

    if matches!(
        policy.overrides.get(permission),
        Some(OverrideEffect::Allow)
    ) || policy.role_permissions.contains(permission)
    {
        return AccessDecision::Allow;
    }

    AccessDecision::Deny
}

/// Ensures an actor can only grant permissions they themselves already hold.
pub fn can_grant_permissions(actor: &AccessPolicy, requested: &[&str]) -> bool {
    if !actor.is_active {
        return false;
    }
    requested
        .iter()
        .all(|perm| evaluate_permission(actor, perm, None) == AccessDecision::Allow)
}
