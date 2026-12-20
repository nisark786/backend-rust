use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use app::auth::{
    AuditLogger, AuthService, PasswordHasher, PolicyRepository, RefreshTokenRepository,
    RefreshTokenService, TokenService, UserRepository,
};
use app::error::AppError;
use chrono::{Duration, Utc};
use domain::auth::{
    AuditEntry, AuthClaims, AuthError, BusinessRow, IdentifyBusinessRow, LoginRequest,
    MembershipRow, NewRefreshSession, RefreshSessionRow, UserRow,
};
use domain::rbac::{AccessPolicy, PhoneNumber};
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockUserRepo {
    user: Option<UserRow>,
    business: Option<BusinessRow>,
    membership: Option<MembershipRow>,
    businesses: Vec<IdentifyBusinessRow>,
}

impl UserRepository for MockUserRepo {
    async fn find_by_phone(&self, _phone: &str) -> Result<Option<UserRow>, AppError> {
        Ok(self.user.clone())
    }

    async fn find_business(&self, _id: Uuid) -> Result<Option<BusinessRow>, AppError> {
        Ok(self.business.clone())
    }

    async fn find_membership(
        &self,
        _user_id: Uuid,
        _business_id: Uuid,
    ) -> Result<Option<MembershipRow>, AppError> {
        Ok(self.membership.clone())
    }

    async fn list_user_businesses(
        &self,
        _user_id: Uuid,
    ) -> Result<Vec<IdentifyBusinessRow>, AppError> {
        Ok(self.businesses.clone())
    }

    async fn phone_exists(&self, _phone: &str) -> Result<bool, AppError> {
        Ok(false)
    }

    async fn create_user_with_business(
        &self,
        _phone: &str,
        _full_name: &str,
        _password_hash: &str,
        _business_name: &str,
    ) -> Result<(Uuid, Uuid), AppError> {
        Ok((Uuid::new_v4(), Uuid::new_v4()))
    }
}

#[derive(Clone)]
struct MockPolicyRepo;

impl PolicyRepository for MockPolicyRepo {
    async fn load_access_policy(
        &self,
        _membership_id: Uuid,
        _business_id: Uuid,
    ) -> Result<AccessPolicy, AppError> {
        Ok(AccessPolicy {
            is_active: true,
            is_owner: false,
            all_locations: true,
            role_permissions: HashSet::from(["read".to_string(), "write".to_string()]),
            allowed_locations: HashSet::new(),
            overrides: HashMap::new(),
        })
    }
}

#[derive(Clone)]
struct MockRefreshRepo {
    stored: Arc<Mutex<Vec<NewRefreshSession>>>,
    session_to_find: Option<RefreshSessionRow>,
    revoked_families: Arc<Mutex<Vec<Uuid>>>,
}

impl MockRefreshRepo {
    fn new() -> Self {
        Self {
            stored: Arc::new(Mutex::new(vec![])),
            session_to_find: None,
            revoked_families: Arc::new(Mutex::new(vec![])),
        }
    }

    fn with_session(mut self, session: RefreshSessionRow) -> Self {
        self.session_to_find = Some(session);
        self
    }
}

impl RefreshTokenRepository for MockRefreshRepo {
    async fn store(&self, session: NewRefreshSession) -> Result<(), AppError> {
        self.stored.lock().unwrap().push(session);
        Ok(())
    }

    async fn find_by_hash(&self, _token_hash: &str) -> Result<Option<RefreshSessionRow>, AppError> {
        Ok(self.session_to_find.clone())
    }

    async fn revoke_family(&self, family_id: Uuid) -> Result<(), AppError> {
        self.revoked_families.lock().unwrap().push(family_id);
        Ok(())
    }

    async fn replace(&self, _old_id: Uuid, new_session: NewRefreshSession) -> Result<(), AppError> {
        self.stored.lock().unwrap().push(new_session);
        Ok(())
    }
}

#[derive(Clone)]
struct MockAuditLogger {
    entries: Arc<Mutex<Vec<AuditEntry>>>,
}

impl MockAuditLogger {
    fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(vec![])),
        }
    }
}

impl AuditLogger for MockAuditLogger {
    async fn log(&self, entry: AuditEntry) -> Result<(), AppError> {
        self.entries.lock().unwrap().push(entry);
        Ok(())
    }
}

#[derive(Clone)]
struct MockPasswordHasher {
    should_match: bool,
}

impl PasswordHasher for MockPasswordHasher {
    fn verify(&self, _password: &str, _hash: &str) -> Result<bool, AppError> {
        Ok(self.should_match)
    }

    fn hash(&self, password: &str) -> Result<String, AppError> {
        Ok(format!("mock-hash-{password}"))
    }
}

#[derive(Clone)]
struct MockTokenService;

impl TokenService for MockTokenService {
    fn issue_access_token(&self, claims: &AuthClaims) -> Result<String, AppError> {
        Ok(format!("mock-jwt-{}", claims.sub))
    }

    fn decode_access_token(&self, token: &str) -> Result<AuthClaims, AppError> {
        let sub = token
            .strip_prefix("mock-jwt-")
            .and_then(|s| s.parse::<Uuid>().ok())
            .ok_or(AppError::Auth(AuthError::TokenExpired))?;
        Ok(AuthClaims {
            sub,
            business_id: Uuid::new_v4(),
            membership_id: Uuid::new_v4(),
            auth_version: 1,
            exp: (Utc::now() + Duration::minutes(15)).timestamp(),
            iat: Utc::now().timestamp(),
        })
    }
}

#[derive(Clone)]
struct MockRefreshTokenService;

impl RefreshTokenService for MockRefreshTokenService {
    fn generate(&self) -> String {
        "mock-refresh-token".to_string()
    }

    fn hash(&self, _token: &str) -> String {
        "mock-hash".to_string()
    }
}

// ---------------------------------------------------------------------------
// Test fixtures
// ---------------------------------------------------------------------------

fn user_id() -> Uuid {
    Uuid::parse_str("00000000-0000-0000-0000-000000000001").unwrap()
}
fn business_id() -> Uuid {
    Uuid::parse_str("00000000-0000-0000-0000-000000000002").unwrap()
}
fn membership_id() -> Uuid {
    Uuid::parse_str("00000000-0000-0000-0000-000000000003").unwrap()
}

fn active_user() -> UserRow {
    UserRow {
        id: user_id(),
        phone_number: "+919876543210".to_string(),
        full_name: "Test User".to_string(),
        password_hash: "hashed".to_string(),
        is_active: true,
    }
}

fn active_business() -> BusinessRow {
    BusinessRow {
        id: business_id(),
        name: "Test Business".to_string(),
        is_active: true,
    }
}

fn active_membership() -> MembershipRow {
    MembershipRow {
        id: membership_id(),
        business_id: business_id(),
        user_id: user_id(),
        is_active: true,
        all_locations: true,
        auth_version: 1,
    }
}

fn login_request() -> LoginRequest {
    LoginRequest {
        phone_number: PhoneNumber::parse("+919876543210").unwrap(),
        password: "correct-password".to_string(),
        business_id: business_id(),
    }
}

fn build_service(
    user_repo: MockUserRepo,
    refresh_repo: MockRefreshRepo,
    audit: MockAuditLogger,
    password_match: bool,
) -> AuthService<
    MockUserRepo,
    MockPolicyRepo,
    MockRefreshRepo,
    MockAuditLogger,
    MockPasswordHasher,
    MockTokenService,
    MockRefreshTokenService,
> {
    AuthService {
        users: user_repo,
        policies: MockPolicyRepo,
        refresh_repo,
        audit,
        password_hasher: MockPasswordHasher {
            should_match: password_match,
        },
        token_service: MockTokenService,
        refresh_token_service: MockRefreshTokenService,
        refresh_token_ttl: Duration::days(7),
    }
}

// ---------------------------------------------------------------------------
// Login tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_success_returns_tokens_and_user_info() {
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new();
    let audit = MockAuditLogger::new();

    let service = build_service(user_repo, refresh_repo.clone(), audit.clone(), true);
    let result = service.login(login_request()).await.unwrap();

    assert_eq!(result.user_id, user_id());
    assert_eq!(result.business_id, business_id());
    assert_eq!(result.full_name, "Test User");
    assert!(!result.tokens.access_token.is_empty());
    assert!(!result.tokens.refresh_token.is_empty());
    assert!(!result.permissions.is_empty());

    assert_eq!(refresh_repo.stored.lock().unwrap().len(), 1);
    assert_eq!(audit.entries.lock().unwrap().len(), 1);
    assert_eq!(audit.entries.lock().unwrap()[0].action, "auth.login");
}

#[tokio::test]
async fn login_wrong_password_returns_invalid_credentials() {
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        false,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_user_not_found_returns_invalid_credentials() {
    let user_repo = MockUserRepo {
        user: None,
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_inactive_user_returns_error() {
    let mut user = active_user();
    user.is_active = false;
    let user_repo = MockUserRepo {
        user: Some(user),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InactiveUser)));
}

#[tokio::test]
async fn login_inactive_business_returns_error() {
    let mut biz = active_business();
    biz.is_active = false;
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(biz),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InactiveBusiness)));
}

#[tokio::test]
async fn login_inactive_membership_returns_error() {
    let mut mem = active_membership();
    mem.is_active = false;
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(mem),
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}

#[tokio::test]
async fn login_no_membership_returns_not_found() {
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: None,
        businesses: vec![],
    };
    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.login(login_request()).await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::MembershipNotFound)));
}

// ---------------------------------------------------------------------------
// Refresh tests
// ---------------------------------------------------------------------------

fn valid_refresh_session() -> RefreshSessionRow {
    RefreshSessionRow {
        id: Uuid::new_v4(),
        user_id: user_id(),
        business_id: business_id(),
        family_id: Uuid::new_v4(),
        token_hash: "mock-hash".to_string(),
        expires_at: Utc::now() + Duration::days(7),
        revoked_at: None,
        replaced_by_id: None,
    }
}

#[tokio::test]
async fn refresh_success_rotates_tokens() {
    let session = valid_refresh_session();
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new().with_session(session);
    let audit = MockAuditLogger::new();

    let service = build_service(user_repo, refresh_repo.clone(), audit.clone(), true);
    let result = service.refresh("some-token").await.unwrap();

    assert!(!result.tokens.access_token.is_empty());
    assert!(!result.tokens.refresh_token.is_empty());
    assert_eq!(refresh_repo.stored.lock().unwrap().len(), 1);
    assert_eq!(audit.entries.lock().unwrap()[0].action, "auth.refresh");
}

#[tokio::test]
async fn refresh_revoked_token_triggers_family_revoke() {
    let mut session = valid_refresh_session();
    session.revoked_at = Some(Utc::now());
    let family_id = session.family_id;

    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new().with_session(session);

    let service = build_service(
        user_repo,
        refresh_repo.clone(),
        MockAuditLogger::new(),
        true,
    );
    let err = service.refresh("reused-token").await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::TokenReused)));
    assert_eq!(refresh_repo.revoked_families.lock().unwrap()[0], family_id);
}

#[tokio::test]
async fn refresh_expired_token_returns_error() {
    let mut session = valid_refresh_session();
    session.expires_at = Utc::now() - Duration::hours(1);

    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new().with_session(session);

    let service = build_service(user_repo, refresh_repo, MockAuditLogger::new(), true);
    let err = service.refresh("expired-token").await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::TokenExpired)));
}

#[tokio::test]
async fn refresh_inactive_membership_returns_error() {
    let session = valid_refresh_session();
    let mut mem = active_membership();
    mem.is_active = false;

    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(mem),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new().with_session(session);

    let service = build_service(user_repo, refresh_repo, MockAuditLogger::new(), true);
    let err = service.refresh("some-token").await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}

// ---------------------------------------------------------------------------
// Logout tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn logout_revokes_family_and_audits() {
    let session = valid_refresh_session();
    let family_id = session.family_id;

    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: Some(active_business()),
        membership: Some(active_membership()),
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new().with_session(session);
    let audit = MockAuditLogger::new();

    let service = build_service(user_repo, refresh_repo.clone(), audit.clone(), true);
    service.logout("some-token").await.unwrap();

    assert_eq!(refresh_repo.revoked_families.lock().unwrap()[0], family_id);
    assert_eq!(audit.entries.lock().unwrap()[0].action, "auth.logout");
}

#[tokio::test]
async fn logout_unknown_token_succeeds_silently() {
    let user_repo = MockUserRepo {
        user: None,
        business: None,
        membership: None,
        businesses: vec![],
    };
    let refresh_repo = MockRefreshRepo::new();
    let audit = MockAuditLogger::new();

    let service = build_service(user_repo, refresh_repo, audit.clone(), true);
    service.logout("unknown-token").await.unwrap();

    assert!(audit.entries.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Identify tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn identify_returns_user_businesses() {
    let biz_a = IdentifyBusinessRow {
        id: Uuid::new_v4(),
        name: "Alpha Corp".to_string(),
    };
    let biz_b = IdentifyBusinessRow {
        id: Uuid::new_v4(),
        name: "Beta Ltd".to_string(),
    };

    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: None,
        membership: None,
        businesses: vec![biz_a.clone(), biz_b.clone()],
    };
    let audit = MockAuditLogger::new();

    let service = build_service(user_repo, MockRefreshRepo::new(), audit.clone(), true);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let result = service.identify(&phone, "correct-password").await.unwrap();

    assert_eq!(result.user_id, user_id());
    assert_eq!(result.full_name, "Test User");
    assert_eq!(result.businesses.len(), 2);
    assert_eq!(result.businesses[0].name, "Alpha Corp");
    assert_eq!(result.businesses[1].name, "Beta Ltd");
    assert_eq!(audit.entries.lock().unwrap()[0].action, "auth.identify");
}

#[tokio::test]
async fn identify_wrong_password_returns_invalid_credentials() {
    let user_repo = MockUserRepo {
        user: Some(active_user()),
        business: None,
        membership: None,
        businesses: vec![],
    };

    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        false,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service.identify(&phone, "wrong").await.unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn identify_inactive_user_returns_error() {
    let mut user = active_user();
    user.is_active = false;

    let user_repo = MockUserRepo {
        user: Some(user),
        business: None,
        membership: None,
        businesses: vec![],
    };

    let service = build_service(
        user_repo,
        MockRefreshRepo::new(),
        MockAuditLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .identify(&phone, "correct-password")
        .await
        .unwrap_err();

    assert!(matches!(err, AppError::Auth(AuthError::InactiveUser)));
}
