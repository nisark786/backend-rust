use std::sync::{Arc, Mutex};

use app::auth::{
    AuthService, BoxFuture, EmailSender, GoogleClaims, GoogleTokenVerifier, OtpRepository,
    PasswordHasher, RefreshTokenLookup, RefreshTokenService, TokenService, UserRepository,
};
use app::error::AppError;
use app::persistence::{
    AuthEventLogger, CreateSessionPersistence, RegisterPersistence, RotateRefreshPersistence,
    SelectionChallengePersistence, SwitchBusinessPersistence,
};
use chrono::{DateTime, Duration, Utc};
use domain::auth::{
    AuthClaims, AuthError, AuthEvent, BusinessRow, ConsumeChallengeOutput, GooglePendingClaims,
    IdentifyBusinessRow, LoginResult, RefreshSessionRow, RegistrationInput, RegistrationOutput,
    RotateInput, RotateOutput, SelectionChallengeInput, SessionInput, SessionOutput, SwitchInput,
    SwitchOutput, UserRow,
};
use domain::rbac::Email;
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
    async fn find_by_email(&self, _email: &str) -> Result<Option<UserRow>, AppError> {
        Ok(self.user.clone())
    }

    async fn find_by_google_id(&self, _google_id: &str) -> Result<Option<UserRow>, AppError> {
        Ok(None)
    }

    async fn find_by_id(&self, _id: Uuid) -> Result<Option<UserRow>, AppError> {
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

    async fn update_password_hash(&self, _user_id: Uuid, _new_hash: &str) -> Result<(), AppError> {
        Ok(())
    }

    async fn revoke_all_sessions_for_user(&self, _user_id: Uuid) -> Result<(), AppError> {
        Ok(())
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
struct MockSelectionChallengePersistence {
    consume_result: Option<ConsumeChallengeOutput>,
    issued: Arc<Mutex<Vec<String>>>,
}

impl MockSelectionChallengePersistence {
    fn returning(output: ConsumeChallengeOutput) -> Self {
        Self {
            consume_result: Some(output),
            issued: Arc::new(Mutex::new(vec![])),
        }
    }

    fn none() -> Self {
        Self {
            consume_result: None,
            issued: Arc::new(Mutex::new(vec![])),
        }
    }
}

impl SelectionChallengePersistence for MockSelectionChallengePersistence {
    async fn issue_challenge(&self, input: SelectionChallengeInput) -> Result<(), AppError> {
        self.issued
            .lock()
            .unwrap()
            .push(input.challenge_hash.clone());
        Ok(())
    }

    async fn resolve_challenge(
        &self,
        hash: &str,
    ) -> Result<Option<ConsumeChallengeOutput>, AppError> {
        self.consume_challenge(hash).await
    }
    async fn consume_challenge(
        &self,
        _challenge_hash: &str,
    ) -> Result<Option<ConsumeChallengeOutput>, AppError> {
        Ok(self.consume_result.clone())
    }
}

#[derive(Clone)]
struct MockSwitchBusinessPersistence {
    result: Result<SwitchOutput, AuthError>,
}

impl MockSwitchBusinessPersistence {
    fn ok(output: SwitchOutput) -> Self {
        Self { result: Ok(output) }
    }

    fn err(e: AuthError) -> Self {
        Self { result: Err(e) }
    }
}

impl SwitchBusinessPersistence for MockSwitchBusinessPersistence {
    async fn switch_business(&self, _input: SwitchInput) -> Result<SwitchOutput, AppError> {
        self.result.clone().map_err(AppError::Auth)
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
            session_id: Uuid::new_v4(),
            sub,
            business_id: Uuid::new_v4(),
            membership_id: Uuid::new_v4(),
            auth_version: 1,
            exp: (Utc::now() + Duration::minutes(15)).timestamp(),
            iat: Utc::now().timestamp(),
        })
    }

    fn issue_pending_token(&self, claims: &GooglePendingClaims) -> Result<String, AppError> {
        Ok(format!("mock-pending-{}", claims.google_id))
    }

    fn decode_pending_token(&self, token: &str) -> Result<GooglePendingClaims, AppError> {
        let google_id = token
            .strip_prefix("mock-pending-")
            .ok_or(AppError::Auth(AuthError::PendingTokenInvalid))?
            .to_string();
        let now = Utc::now();
        Ok(GooglePendingClaims {
            google_id,
            email: "pending@example.com".into(),
            full_name: "Pending User".into(),
            exp: (now + Duration::minutes(5)).timestamp(),
            iat: now.timestamp(),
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

struct MockOtpRepository {
    otp_valid: bool,
    last_sent: Option<DateTime<Utc>>,
}

impl OtpRepository for MockOtpRepository {
    fn create_otp<'a>(
        &'a self,
        _email: &'a str,
        _purpose: &'a str,
        _ip: Option<String>,
    ) -> BoxFuture<'a, Result<String, AppError>> {
        Box::pin(async move { Ok("123456".to_string()) })
    }

    fn verify_and_consume<'a>(
        &'a self,
        _email: &'a str,
        _otp_code: &'a str,
        _purpose: &'a str,
    ) -> BoxFuture<'a, Result<bool, AppError>> {
        let valid = self.otp_valid;
        Box::pin(async move { Ok(valid) })
    }

    fn last_sent_at<'a>(
        &'a self,
        _email: &'a str,
        _purpose: &'a str,
    ) -> BoxFuture<'a, Result<Option<DateTime<Utc>>, AppError>> {
        let last = self.last_sent;
        Box::pin(async move { Ok(last) })
    }

    fn invalidate_active<'a>(
        &'a self,
        _email: &'a str,
        _purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
}

struct MockEmailSender;

impl EmailSender for MockEmailSender {
    fn send_otp_email<'a>(
        &'a self,
        _to: &'a str,
        _otp_code: &'a str,
        _purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move { Ok(()) })
    }
}

struct MockGoogleVerifier {
    claims: Option<GoogleClaims>,
}

impl GoogleTokenVerifier for MockGoogleVerifier {
    fn verify<'a>(&'a self, _id_token: &'a str) -> BoxFuture<'a, Result<GoogleClaims, AppError>> {
        let result = match &self.claims {
            Some(c) => Ok(c.clone()),
            None => Err(AppError::Auth(AuthError::GoogleTokenInvalid)),
        };
        Box::pin(async move { result })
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
        email: "user@example.com".to_string(),
        full_name: "Test User".to_string(),
        password_hash: Some("hashed".to_string()),
        is_active: true,
        email_verified_at: Some(Utc::now()),
        google_id: None,
    }
}

fn active_business() -> BusinessRow {
    BusinessRow {
        id: business_id(),
        name: "Test Business".to_string(),
        is_active: true,
    }
}

fn one_business() -> Vec<IdentifyBusinessRow> {
    vec![IdentifyBusinessRow {
        id: business_id(),
        name: "Test Business".to_string(),
    }]
}

fn two_businesses() -> Vec<IdentifyBusinessRow> {
    vec![
        IdentifyBusinessRow {
            id: business_id(),
            name: "Alpha Corp".to_string(),
        },
        IdentifyBusinessRow {
            id: Uuid::parse_str("00000000-0000-0000-0000-000000000099").unwrap(),
            name: "Beta Ltd".to_string(),
        },
    ]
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

fn default_switch_output() -> SwitchOutput {
    SwitchOutput {
        full_name: "Test User".into(),
        business_name: "Beta Ltd".into(),
        membership_id: membership_id(),
        auth_version: 1,
        new_session_id: Uuid::new_v4(),
        permissions: vec!["read".to_string(), "write".to_string()],
    }
}

type TestService = AuthService<
    MockUserRepo,
    MockRegPersistence,
    MockSessionPersistence,
    MockRotatePersistence,
    MockRefreshLookup,
    MockPasswordHasher,
    MockTokenService,
    MockRefreshTokenService,
    MockAuthEventLogger,
    MockSelectionChallengePersistence,
    MockSwitchBusinessPersistence,
>;

#[allow(clippy::too_many_arguments)]
fn build_service(
    user_repo: MockUserRepo,
    session_persistence: MockSessionPersistence,
    reg_persistence: MockRegPersistence,
    rotate_persistence: MockRotatePersistence,
    refresh_lookup: MockRefreshLookup,
    auth_event_logger: MockAuthEventLogger,
    selection_challenge: MockSelectionChallengePersistence,
    switch_persistence: MockSwitchBusinessPersistence,
    password_match: bool,
) -> TestService {
    AuthService {
        users: user_repo,
        reg_persistence,
        session_persistence,
        rotate_persistence,
        refresh_lookup,
        auth_event_logger,
        selection_challenge_persistence: selection_challenge,
        switch_persistence,
        password_hasher: MockPasswordHasher {
            should_match: password_match,
        },
        token_service: MockTokenService,
        refresh_token_service: MockRefreshTokenService,
        access_ttl: Duration::minutes(15),
        absolute_ttl: Duration::days(30),
        challenge_ttl: Duration::minutes(5),
        refresh_token_ttl: Duration::days(7),
        otp_repo: Arc::new(MockOtpRepository {
            otp_valid: true,
            last_sent: None,
        }),
        email_sender: Arc::new(MockEmailSender),
        google_verifier: Arc::new(MockGoogleVerifier { claims: None }),
    }
}

fn default_service(password_match: bool) -> TestService {
    build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        password_match,
    )
}

// ---------------------------------------------------------------------------
// Login tests — single-business path
// ---------------------------------------------------------------------------

#[tokio::test]
async fn login_success_single_business_returns_authenticated() {
    let auth_event_logger = MockAuthEventLogger::new();
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        auth_event_logger.clone(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let email = Email::parse("user@example.com").unwrap();
    let result = service.login(&email, "correct-password").await.unwrap();

    let LoginResult::Authenticated {
        user_id,
        business_id,
        full_name,
        permissions,
        tokens,
        ..
    } = result
    else {
        panic!("expected Authenticated, got BusinessSelectionRequired");
    };

    assert_eq!(user_id, self::user_id());
    assert_eq!(business_id, self::business_id());
    assert_eq!(full_name, "Test User");
    assert!(!tokens.access_token.is_empty());
    assert!(!tokens.refresh_token.is_empty());
    assert!(!permissions.is_empty());
    assert_eq!(auth_event_logger.events.lock().unwrap()[0], "auth.login");
}

#[tokio::test]
async fn login_multi_business_returns_selection_required() {
    let selection_challenge = MockSelectionChallengePersistence::none();
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: None,
            businesses: two_businesses(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        selection_challenge.clone(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let email = Email::parse("user@example.com").unwrap();
    let result = service.login(&email, "correct-password").await.unwrap();

    let LoginResult::BusinessSelectionRequired {
        challenge_token,
        expires_in,
        businesses,
    } = result
    else {
        panic!("expected BusinessSelectionRequired, got Authenticated");
    };

    assert!(!challenge_token.is_empty());
    assert_eq!(expires_in, 300);
    assert_eq!(businesses.len(), 2);
    assert_eq!(businesses[0].name, "Alpha Corp");
    assert_eq!(selection_challenge.issued.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn login_no_businesses_returns_membership_not_found() {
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "pw").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::MembershipNotFound)));
}

#[tokio::test]
async fn login_wrong_password_returns_invalid_credentials() {
    let service = default_service(false);
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "wrong").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_user_not_found_returns_invalid_credentials() {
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "pw").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InvalidCredentials)));
}

#[tokio::test]
async fn login_inactive_user_returns_error() {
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "pw").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveUser)));
}

#[tokio::test]
async fn login_unverified_email_returns_error() {
    let mut user = active_user();
    user.email_verified_at = None;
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "pw").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::EmailNotVerified)));
}

#[tokio::test]
async fn login_inactive_membership_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: None,
            businesses: one_business(),
        },
        MockSessionPersistence::err(AuthError::InactiveMembership),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service.login(&email, "pw").await.unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}

// ---------------------------------------------------------------------------
// Select-business tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn select_business_success_returns_authenticated() {
    let challenge_output = ConsumeChallengeOutput { user_id: user_id() };
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::returning(challenge_output),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let result = service
        .select_business("some-challenge-token", business_id())
        .await
        .unwrap();

    let LoginResult::Authenticated {
        user_id, full_name, ..
    } = result
    else {
        panic!("expected Authenticated");
    };
    assert_eq!(user_id, self::user_id());
    assert_eq!(full_name, "Test User");
}

#[tokio::test]
async fn select_business_invalid_challenge_returns_error() {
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
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let err = service
        .select_business("bad-token", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::ChallengeInvalid)));
}

#[tokio::test]
async fn select_business_inactive_business_returns_error() {
    let mut biz = active_business();
    biz.is_active = false;
    let challenge_output = ConsumeChallengeOutput { user_id: user_id() };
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
        MockSelectionChallengePersistence::returning(challenge_output),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let err = service
        .select_business("some-challenge", business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveBusiness)));
}

// ---------------------------------------------------------------------------
// Registration tests (two-step OTP flow)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn complete_registration_success_returns_authenticated() {
    let service = default_service(true);
    let email = Email::parse("new@example.com").unwrap();
    let result = service
        .complete_registration(&email, "123456", "12345678", "Test User", "My Business")
        .await
        .unwrap();

    let LoginResult::Authenticated {
        user_id,
        business_id,
        full_name,
        business_name,
        tokens,
        ..
    } = result
    else {
        panic!("expected Authenticated");
    };
    assert_eq!(user_id, self::user_id());
    assert_eq!(business_id, self::business_id());
    assert_eq!(full_name, "Test User");
    assert_eq!(business_name, "My Business");
    assert!(!tokens.access_token.is_empty());
}

#[tokio::test]
async fn complete_registration_invalid_otp_returns_error() {
    let mut service = default_service(true);
    service.otp_repo = Arc::new(MockOtpRepository {
        otp_valid: false,
        last_sent: None,
    });
    let email = Email::parse("new@example.com").unwrap();
    let err = service
        .complete_registration(&email, "000000", "12345678", "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::OtpInvalid)));
}

#[tokio::test]
async fn complete_registration_weak_password_returns_error() {
    let service = default_service(true);
    let email = Email::parse("new@example.com").unwrap();
    let err = service
        .complete_registration(&email, "123456", "1234567", "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::WeakPassword)));
}

#[tokio::test]
async fn complete_registration_weak_password_unicode_8_chars_allowed() {
    let service = default_service(true);
    let email = Email::parse("new@example.com").unwrap();
    let emoji_pw = "😀😁😂😃😄😅😆😇";
    assert_eq!(emoji_pw.chars().count(), 8);
    let result = service
        .complete_registration(&email, "123456", emoji_pw, "Name", "Biz")
        .await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn complete_registration_weak_password_unicode_7_chars_rejected() {
    let service = default_service(true);
    let email = Email::parse("new@example.com").unwrap();
    let emoji_pw = "😀😁😂😃😄😅😆";
    assert_eq!(emoji_pw.chars().count(), 7);
    let err = service
        .complete_registration(&email, "123456", emoji_pw, "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::WeakPassword)));
}

#[tokio::test]
async fn complete_registration_duplicate_email_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::err(AuthError::EmailAlreadyRegistered),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new(),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );
    let email = Email::parse("user@example.com").unwrap();
    let err = service
        .complete_registration(&email, "123456", "12345678", "Name", "Biz")
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AppError::Auth(AuthError::EmailAlreadyRegistered)
    ));
}

#[tokio::test]
async fn initiate_registration_weak_password_returns_error() {
    let service = default_service(true);
    let email = Email::parse("new@example.com").unwrap();
    let err = service
        .initiate_registration(&email, "1234567", "Name", "Biz", None)
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::WeakPassword)));
}

#[tokio::test]
async fn resend_otp_too_soon_returns_error() {
    let recent = Utc::now() - Duration::seconds(10);
    let mut service = default_service(true);
    service.otp_repo = Arc::new(MockOtpRepository {
        otp_valid: true,
        last_sent: Some(recent),
    });
    let email = Email::parse("user@example.com").unwrap();
    let err = service
        .resend_otp(&email, "verify_registration", None)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AppError::Auth(AuthError::ResendTooSoon { .. })
    ));
}

#[tokio::test]
async fn resend_otp_after_cooldown_succeeds() {
    let old = Utc::now() - Duration::seconds(90);
    let mut service = default_service(true);
    service.otp_repo = Arc::new(MockOtpRepository {
        otp_valid: true,
        last_sent: Some(old),
    });
    let email = Email::parse("user@example.com").unwrap();
    service
        .resend_otp(&email, "verify_registration", None)
        .await
        .unwrap();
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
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
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    service.logout("unknown-token").await.unwrap();
}

// ---------------------------------------------------------------------------
// Switch-business tests
// ---------------------------------------------------------------------------

fn active_refresh_session() -> RefreshSessionRow {
    RefreshSessionRow {
        id: Uuid::parse_str("00000000-0000-0000-0000-000000000010").unwrap(),
        user_id: user_id(),
        business_id: business_id(),
        family_id: Uuid::parse_str("00000000-0000-0000-0000-000000000011").unwrap(),
        token_hash: "mock-hash".to_string(),
        expires_at: Utc::now() + Duration::days(7),
        revoked_at: None,
        replaced_by_id: None,
    }
}

fn target_business_id() -> Uuid {
    Uuid::parse_str("00000000-0000-0000-0000-000000000099").unwrap()
}

#[tokio::test]
async fn switch_business_success_returns_authenticated() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(BusinessRow {
                id: target_business_id(),
                name: "Target Corp".to_string(),
                is_active: true,
            }),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new().with_session(active_refresh_session()),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let result = service
        .switch_business("mock-refresh-token", target_business_id())
        .await
        .unwrap();

    let LoginResult::Authenticated {
        user_id: got_user_id,
        business_id: got_business_id,
        full_name,
        ..
    } = result
    else {
        panic!("expected Authenticated");
    };

    assert_eq!(got_user_id, user_id());
    assert_eq!(got_business_id, target_business_id());
    assert_eq!(full_name, "Test User");
}

#[tokio::test]
async fn switch_business_revoked_token_returns_error() {
    let revoked_session = RefreshSessionRow {
        revoked_at: Some(Utc::now() - Duration::seconds(1)),
        ..active_refresh_session()
    };

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new().with_session(revoked_session),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let err = service
        .switch_business("mock-refresh-token", target_business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::TokenRevoked)));
}

#[tokio::test]
async fn switch_business_expired_token_returns_error() {
    let expired_session = RefreshSessionRow {
        expires_at: Utc::now() - Duration::seconds(1),
        ..active_refresh_session()
    };

    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new().with_session(expired_session),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::ok(default_switch_output()),
        true,
    );

    let err = service
        .switch_business("mock-refresh-token", target_business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::TokenExpired)));
}

#[tokio::test]
async fn switch_business_membership_not_found_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new().with_session(active_refresh_session()),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::err(AuthError::MembershipNotFound),
        true,
    );

    let err = service
        .switch_business("mock-refresh-token", target_business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::MembershipNotFound)));
}

#[tokio::test]
async fn switch_business_inactive_membership_returns_error() {
    let service = build_service(
        MockUserRepo {
            user: Some(active_user()),
            business: Some(active_business()),
            businesses: one_business(),
        },
        MockSessionPersistence::ok(default_session_output()),
        MockRegPersistence::ok(default_reg_output()),
        MockRotatePersistence::ok(default_rotate_output()),
        MockRefreshLookup::new().with_session(active_refresh_session()),
        MockAuthEventLogger::new(),
        MockSelectionChallengePersistence::none(),
        MockSwitchBusinessPersistence::err(AuthError::InactiveMembership),
        true,
    );

    let err = service
        .switch_business("mock-refresh-token", target_business_id())
        .await
        .unwrap_err();
    assert!(matches!(err, AppError::Auth(AuthError::InactiveMembership)));
}
