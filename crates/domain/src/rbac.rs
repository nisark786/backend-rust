//! Pure authentication identifiers and deny-by-default RBAC policy evaluation.
//!
//! Zero I/O dependencies so every authorization invariant is unit-testable directly.

use std::collections::{HashMap, HashSet};
use std::fmt;

/// Errors raised by pure identity or authorization checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RbacError {
    InvalidPhoneNumber(&'static str),
}

impl fmt::Display for RbacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPhoneNumber(reason) => write!(f, "invalid phone number: {reason}"),
        }
    }
}

impl std::error::Error for RbacError {}

/// Normalized E.164 mobile number (e.g. `+919876543210`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PhoneNumber(String);

impl PhoneNumber {
    /// Strips spaces and dashes, then validates strict E.164 (`+` followed by 8–15 digits).
    pub fn parse(raw: &str) -> Result<Self, RbacError> {
        let cleaned: String = raw
            .trim()
            .chars()
            .filter(|c| *c != ' ' && *c != '-')
            .collect();

        let Some(digits) = cleaned.strip_prefix('+') else {
            return Err(RbacError::InvalidPhoneNumber("must start with '+'"));
        };
        if !(8..=15).contains(&digits.len()) {
            return Err(RbacError::InvalidPhoneNumber(
                "must contain 8 to 15 digits after '+'",
            ));
        }
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return Err(RbacError::InvalidPhoneNumber(
                "must contain only digits after '+'",
            ));
        }
        Ok(Self(cleaned))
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

/// Ensures a non-owner can only grant permissions they themselves already hold.
pub fn can_grant_permissions(actor: &AccessPolicy, requested: &[&str]) -> bool {
    if !actor.is_active {
        return false;
    }
    if actor.is_owner {
        return true;
    }
    requested
        .iter()
        .all(|perm| evaluate_permission(actor, perm, None) == AccessDecision::Allow)
}
