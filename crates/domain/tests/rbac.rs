use std::collections::{HashMap, HashSet};

use domain::rbac::{
    AccessDecision, AccessPolicy, OverrideEffect, PhoneNumber, RbacError, can_grant_permissions,
    evaluate_permission,
};

fn set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn phone_number_normalizes_and_validates_e164() {
    let phone = PhoneNumber::parse(" +91 98765-43210 ").expect("valid E.164");
    assert_eq!(phone.as_str(), "+919876543210");

    assert_eq!(
        PhoneNumber::parse("9876543210"),
        Err(RbacError::InvalidPhoneNumber("must start with '+'"))
    );
    assert!(matches!(
        PhoneNumber::parse("+9198"),
        Err(RbacError::InvalidPhoneNumber(_))
    ));
    assert!(matches!(
        PhoneNumber::parse("+9198765abcde"),
        Err(RbacError::InvalidPhoneNumber(_))
    ));
}

#[test]
fn main_vs_assistant_godown_manager_permissions_and_location_scope() {
    let main_manager = AccessPolicy {
        is_active: true,
        is_owner: false,
        all_locations: false,
        allowed_locations: set(&["godown-a", "godown-b"]),
        role_permissions: set(&[
            "inventory.stock:read",
            "inventory.stock:create",
            "inventory.stock:update",
            "inventory.stock:delete",
        ]),
        overrides: HashMap::new(),
    };

    let assistant = AccessPolicy {
        is_active: true,
        is_owner: false,
        all_locations: false,
        allowed_locations: set(&["godown-a"]),
        role_permissions: set(&["inventory.stock:read", "inventory.stock:create"]),
        overrides: HashMap::new(),
    };

    // Main manager has full CRUD on assigned godowns, denied on unassigned outlet.
    assert_eq!(
        evaluate_permission(&main_manager, "inventory.stock:delete", Some("godown-a")),
        AccessDecision::Allow
    );
    assert_eq!(
        evaluate_permission(&main_manager, "inventory.stock:read", Some("outlet-1")),
        AccessDecision::Deny
    );

    // Assistant can read & create on godown-a, blocked from update/delete and godown-b.
    assert_eq!(
        evaluate_permission(&assistant, "inventory.stock:create", Some("godown-a")),
        AccessDecision::Allow
    );
    assert_eq!(
        evaluate_permission(&assistant, "inventory.stock:update", Some("godown-a")),
        AccessDecision::Deny
    );
    assert_eq!(
        evaluate_permission(&assistant, "inventory.stock:delete", Some("godown-a")),
        AccessDecision::Deny
    );
    assert_eq!(
        evaluate_permission(&assistant, "inventory.stock:read", Some("godown-b")),
        AccessDecision::Deny
    );
}

#[test]
fn deny_override_always_wins_even_for_owner() {
    let mut overrides = HashMap::new();
    overrides.insert("inventory.stock:delete".to_string(), OverrideEffect::Deny);

    let owner = AccessPolicy {
        is_active: true,
        is_owner: true,
        all_locations: true,
        allowed_locations: HashSet::new(),
        role_permissions: HashSet::new(),
        overrides,
    };

    assert_eq!(
        evaluate_permission(&owner, "inventory.stock:delete", Some("godown-a")),
        AccessDecision::Deny
    );
    assert_eq!(
        evaluate_permission(&owner, "inventory.stock:update", Some("godown-a")),
        AccessDecision::Allow
    );
}

#[test]
fn inactive_membership_is_always_denied() {
    let inactive_owner = AccessPolicy {
        is_active: false,
        is_owner: true,
        all_locations: true,
        allowed_locations: HashSet::new(),
        role_permissions: HashSet::new(),
        overrides: HashMap::new(),
    };

    assert_eq!(
        evaluate_permission(&inactive_owner, "inventory.stock:read", None),
        AccessDecision::Deny
    );
}

#[test]
fn non_owner_cannot_grant_permissions_they_do_not_hold() {
    let manager = AccessPolicy {
        is_active: true,
        is_owner: false,
        all_locations: true,
        allowed_locations: HashSet::new(),
        role_permissions: set(&["inventory.stock:read", "inventory.stock:create"]),
        overrides: HashMap::new(),
    };

    assert!(can_grant_permissions(&manager, &["inventory.stock:read"]));
    assert!(!can_grant_permissions(
        &manager,
        &["inventory.stock:read", "inventory.stock:delete"]
    ));
}
