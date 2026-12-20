use std::sync::{Arc, Mutex};

use app::auth::{
    AuthService, PasswordHasher, RefreshTokenLookup, RefreshTokenService, TokenService,
    UserRepository,
};
use app::error::AppError;
use app::persistence::{
    AuthEventLogger, CreateSessionPersistence, RegisterPersistence, RotateRefreshPersistence,
};
use chrono::{Duration, Utc};
use domain::auth::{
    AuthClaims, AuthError, AuthEvent, BusinessRow, IdentifyBusinessRow, RefreshSessionRow,
    RegistrationInput, RegistrationOutput, RotateInput, RotateOutput, SessionInput, SessionOutput,
    UserRow,
};
use domain::rbac::PhoneNumber;
use uuid::Uuid;

// ---------------------------------------------------------------------------
// Mock implementations
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct MockUserRepo {
    user: Option<UserRow>,
    business: Option<BusinessRow>,
    businesses: Vec<IdentifyBusinessRow>,
}

impl UserRepository for MockUserRepo {
    async fn find_by_phone(&self, _phone: &str) -> Result<Option<UserRow>, AppError> {
        Ok(self.user.clone())
    }

    async fn find_business(&self, _id: Uuid) -> Result<Option<BusinessRow>, AppError> {
        Ok(self.business.clone())
    }

    async fn list_user_businesses(
        &self,
        _user_id: Uuid,
    ) -> Result<Vec<IdentifyBusinessRow>, AppError> {
        Ok(self.businesses.clone())
    }
}

#[derive(Clone)]
struct MockRegPersistence {
    result: Result<RegistrationOutput, AuthError>,
}

impl MockRegPersistence {
    fn ok(output: RegistrationOutput) -> Self {
        Self { result: Ok(output) }
    }

    fn err(e: AuthError) -> Self {
        Self { result: Err(e) }
    }
}

impl RegisterPersistence for MockRegPersistence {
    async fn create_registration(
        &self,
        _input: RegistrationInput,
    ) -> Result<RegistrationOutput, AppError> {
        self.result.clone().map_err(AppError::Auth)
    }
}

#[derive(Clone)]
struct MockSessionPersistence {
    result: Result<SessionOutput, AuthError>,
}

impl MockSessionPersistence {
    fn ok(output: SessionOutput) -> Self {
        Self { result: Ok(output) }
    }

    fn err(e: AuthError) -> Self {
        Self { result: Err(e) }
    }
}

impl CreateSessionPersistence for MockSessionPersistence {
    async fn create_session(&self, _input: SessionInput) -> Result<SessionOutput, AppError> {
        self.result.clone().map_err(AppError::Auth)
    }
}

#[derive(Clone)]
struct MockRotatePersistence {
    result: Result<RotateOutput, AuthError>,
}

impl MockRotatePersistence {
    fn ok(output: RotateOutput) -> Self {
        Self { result: Ok(output) }
    }

    fn err(e: AuthError) -> Self {
        Self { result: Err(e) }
    }
}

impl RotateRefreshPersistence for MockRotatePersistence {
    async fn rotate_refresh(&self, _input: RotateInput) -> Result<RotateOutput, AppError> {
        self.result.clone().map_err(AppError::Auth)
    }
}

#[derive(Clone)]
struct MockRefreshLookup {
    session_to_find: Option<RefreshSessionRow>,
    revoked_families: Arc<Mutex<Vec<Uuid>>>,
}

impl MockRefreshLookup {
    fn new() -> Self {
        Self {
            session_to_find: None,
            revoked_families: Arc::new(Mutex::new(vec![])),
        }
    }

    fn with_session(mut self, session: RefreshSessionRow) -> Self {
        self.session_to_find = Some(session);
        self
    }
}

impl RefreshTokenLookup for MockRefreshLookup {
    async fn find_by_hash(&self, _token_hash: &str) -> Result<Option<RefreshSessionRow>, AppError> {
        Ok(self.session_to_find.clone())
    }

    async fn revoke_family(
        &self,
        family_id: Uuid,
        _user_id: Uuid,
        _business_id: Uuid,
    ) -> Result<(), AppError> {
        self.revoked_families.lock().unwrap().push(family_id);
        Ok(())
    }
}

#[derive(Clone)]
struct MockAuthEventLogger {
    events: Arc<Mutex<Vec<String>>>,
}

impl MockAuthEventLogger {
    fn new() -> Self {
        Self {
            events: Arc::new(Mutex::new(vec![])),
        }
    }
}

impl AuthEventLogger for MockAuthEventLogger {
    async fn log_event(&self, event: AuthEvent) -> Result<(), AppError> {
        self.events.lock().unwrap().push(event.event_type);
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

fn default_session_output() -> SessionOutput {
    SessionOutput {
        membership_id: membership_id(),
        auth_version: 1,
        is_owner: false,
        all_locations: true,
        permissions: vec!["read".to_string(), "write".to_string()],
        session_id: Uuid::new_v4(),
    }
}

fn default_reg_output() -> RegistrationOutput {
    RegistrationOutput {
        user_id: user_id(),
        business_id: business_id(),
        membership_id: membership_id(),
        auth_version: 1,
        is_owner: true,
        permissions: vec!["read".to_string()],
        session_id: Uuid::new_v4(),
    }
}

fn default_rotate_output() -> RotateOutput {
    RotateOutput {
        membership_id: membership_id(),
        auth_version: 1,
        new_session_id: Uuid::new_v4(),
    }
}

fn build_service(
    user_repo: MockUserRepo,
    session_persistence: MockSessionPersistence,
    reg_persistence: MockRegPersistence,
    rotate_persistence: MockRotatePersistence,
    refresh_lookup: MockRefreshLookup,
    auth_event_logger: MockAuthEventLogger,
    password_match: bool,
) -> AuthService<
    MockUserRepo,
    MockRegPersistence,
    MockSessionPersistence,
    MockRotatePersistence,
    MockRefreshLookup,
    MockPasswordHasher,
    MockTokenService,
    MockRefreshTokenService,
    MockAuthEventLogger,
> {
    AuthService {
        users: user_repo,
        reg_persistence,
        session_persistence,
        rotate_persistence,
        refresh_lookup,
        auth_event_logger,
        password_hasher: MockPasswordHasher {
            should_match: password_match,
        },
        token_service: MockTokenService,
        refresh_token_service: MockRefreshTokenService,
        refresh_token_ttl: Duration::days(7),
    }
}

fn default_service(
    password_match: bool,
) -> AuthService<
    MockUserRepo,
    MockRegPersistence,
    MockSessionPersistence,
    MockRotatePersistence,
    MockRefreshLookup,
    MockPasswordHasher,
    MockTokenService,
    MockRefreshTokenService,
    MockAuthEventLogger,
> {
    build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        password_match,
    )
}

// ---------------------------------------------------------------------------
// Login tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_success_returns_tokens_and_user_info() {
    let auth_event_logger = MockAuthEventLogger::new();
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        auth_event_logger.clone(),
        true,
    );

    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let result = service
        .login(&phone, "correct-password", business_id())
        .await
        .unwrap();

    assert_eq!(result.user_id, user_id());
    assert_eq!(result.business_id, business_id());
    assert_eq!(result.full_name, "Test User");
    assert!(!result.tokens.access_token.is_empty());
    assert!(!result.tokens.refresh_token.is_empty());
    assert!(!result.permissions.is_empty());
    assert_eq!(auth_event_logger.events.lock().unwrap()[0], "auth.login");
}

#[tokio::test]
async fn login_wrong_password_returns_invalid_credentials() {
    let service = default_service(false);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "wrong", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_user_not_found_returns_invalid_credentials() {
    let service = build_service(
        MockUserRepo {
            user: None,
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "pw", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_inactive_user_returns_error() {
    let mut user = active_user();
    user.is_active = false;
    let service = build_service(
        MockUserRepo {
            user: Some(user),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "pw", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveUser)));
}

#[tokio::test]
async fn login_inactive_business_returns_error() {
    let mut biz = active_business();
    biz.is_active = false;
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(biz),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "pw", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveBusiness)));
}

#[tokio::test]
async fn login_inactive_membership_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::err(AuthError::InactiveMembership),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "pw", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}

#[tokio::test]
async fn login_no_membership_returns_not_found() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::err(AuthError::MembershipNotFound),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .login(&phone, "pw", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::MembershipNotFound)));
}

// ---------------------------------------------------------------------------
// Register tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_success_returns_tokens() {
    let service = default_service(true);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let result = service
        .register(&phone, "12345678", "Test User", "My Business")
        .await
        .unwrap();
    assert_eq!(result.user_id, user_id());
    assert_eq!(result.business_id, business_id());
    assert!(!result.tokens.access_token.is_empty());
}

#[tokio::test]
async fn register_weak_password_returns_error() {
    let service = default_service(true);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .register(&phone, "1234567", "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::WeakPassword)));
}

#[tokio::test]
async fn register_weak_password_unicode_8_chars_allowed() {
    let service = default_service(true);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    // 8 emoji = 8 Unicode scalar values, should pass
    let emoji_pw = "😀😁😂😃😄😅😆😇";
    assert_eq!(emoji_pw.chars().count(), 8);
    let result = service.register(&phone, emoji_pw, "Name", "Biz").await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn register_weak_password_unicode_7_chars_rejected() {
    let service = default_service(true);
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let emoji_pw = "😀😁😂😃😄😅😆";
    assert_eq!(emoji_pw.chars().count(), 7);
    let err = service
        .register(&phone, emoji_pw, "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::WeakPassword)));
}

#[tokio::test]
async fn register_duplicate_phone_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::err(AuthError::PhoneAlreadyRegistered),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .register(&phone, "12345678", "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AppError::Auth(AuthError::PhoneAlreadyRegistered)
    ));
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
    let refresh_lookup = MockRefreshLookup::new().with_session(session);
    let auth_event_logger = MockAuthEventLogger::new();

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        refresh_lookup,
        auth_event_logger.clone(),
        true,
    );

    let result = service.refresh("some-token").await.unwrap();
    assert!(!result.tokens.access_token.is_empty());
    assert!(!result.tokens.refresh_token.is_empty());
    assert_eq!(auth_event_logger.events.lock().unwrap()[0], "auth.refresh");
}

#[tokio::test]
async fn refresh_revoked_token_triggers_family_revoke() {
    let mut session = valid_refresh_session();
    session.revoked_at = Some(Utc::now());
    let family_id = session.family_id;
    let refresh_lookup = MockRefreshLookup::new().with_session(session);

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        refresh_lookup.clone(),
        MockAuthEventLogger::new(),
        true,
    );

    let err = service.refresh("reused-token").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::TokenReused)));
    assert_eq!(
        refresh_lookup.revoked_families.lock().unwrap()[0],
        family_id
    );
}

#[tokio::test]
async fn refresh_expired_token_returns_error() {
    let mut session = valid_refresh_session();
    session.expires_at = Utc::now() - Duration::hours(1);
    let refresh_lookup = MockRefreshLookup::new().with_session(session);

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        refresh_lookup,
        MockAuthEventLogger::new(),
        true,
    );

    let err = service.refresh("expired-token").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::TokenExpired)));
}

#[tokio::test]
async fn refresh_inactive_membership_returns_error() {
    let session = valid_refresh_session();
    let refresh_lookup = MockRefreshLookup::new().with_session(session);

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::err(AuthError::InactiveMembership),
        refresh_lookup,
        MockAuthEventLogger::new(),
        true,
    );

    let err = service.refresh("some-token").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}

// ---------------------------------------------------------------------------
// Logout tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn logout_revokes_family_and_logs_event() {
    let session = valid_refresh_session();
    let family_id = session.family_id;
    let refresh_lookup = MockRefreshLookup::new().with_session(session);
    let auth_event_logger = MockAuthEventLogger::new();

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        refresh_lookup.clone(),
        auth_event_logger.clone(),
        true,
    );

    service.logout("some-token").await.unwrap();
    assert_eq!(
        refresh_lookup.revoked_families.lock().unwrap()[0],
        family_id
    );
    assert_eq!(auth_event_logger.events.lock().unwrap()[0], "auth.logout");
}

#[tokio::test]
async fn logout_unknown_token_succeeds_silently() {
    let service = build_service(
        MockUserRepo {
            user: None,
            business: None,
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );

    service.logout("unknown-token").await.unwrap();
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
    let auth_event_logger = MockAuthEventLogger::new();

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: None,
            businesses: vec![biz_a.clone(), biz_b.clone()],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        auth_event_logger.clone(),
        true,
    );

    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let result = service.identify(&phone, "correct-password").await.unwrap();
    assert_eq!(result.user_id, user_id());
    assert_eq!(result.full_name, "Test User");
    assert_eq!(result.businesses.len(), 2);
    assert_eq!(result.businesses[0].name, "Alpha Corp");
    assert_eq!(auth_event_logger.events.lock().unwrap()[0], "auth.identify");
}

#[tokio::test]
async fn identify_wrong_password_returns_invalid_credentials() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: None,
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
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
    let service = build_service(
        MockUserRepo {
            user: Some(user),
            business: None,
            businesses: vec![],
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        true,
    );
    let phone = PhoneNumber::parse("+919876543210").unwrap();
    let err = service
        .identify(&phone, "correct-password")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveUser)));
}
