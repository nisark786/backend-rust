//! Authentication use cases: login, refresh, and logout.
//!
//! Depends only on `domain` types and trait-based ports — no framework or DB coupling.

use chrono::Utc;
use domain::auth::{
    AuditEntry, AuthClaims, AuthError, BusinessRow, IdentifyBusinessRow, IdentifyResponse,
    LoginRequest, LoginResponse, MembershipRow, NewRefreshSession, RefreshResult,
    RefreshSessionRow, RegisterRequest, RegisterResponse, TokenPair, UserRow,
};
use domain::rbac::AccessPolicy;
use uuid::Uuid;

use crate::error::AppError;

// ---------------------------------------------------------------------------
// Port traits — implemented by infra
// ---------------------------------------------------------------------------

pub trait PasswordHasher: Send + Sync {
    fn verify(&self, password: &str, hash: &str) -> Result<bool, AppError>;
    fn hash(&self, password: &str) -> Result<String, AppError>;
}

pub trait TokenService: Send + Sync {
    fn issue_access_token(&self, claims: &AuthClaims) -> Result<String, AppError>;
    fn decode_access_token(&self, token: &str) -> Result<AuthClaims, AppError>;
}

pub trait RefreshTokenService: Send + Sync {
    fn generate(&self) -> String;
    fn hash(&self, token: &str) -> String;
}

pub trait UserRepository: Send + Sync {
    fn find_by_phone(
        &self,
        phone: &str,
    ) -> impl Future<Output = Result<Option<UserRow>, AppError>> + Send;

    fn find_business(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<BusinessRow>, AppError>> + Send;

    fn find_membership(
        &self,
        user_id: Uuid,
        business_id: Uuid,
    ) -> impl Future<Output = Result<Option<MembershipRow>, AppError>> + Send;

    fn list_user_businesses(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<Vec<IdentifyBusinessRow>, AppError>> + Send;

    fn phone_exists(
        &self,
        phone: &str,
    ) -> impl Future<Output = Result<bool, AppError>> + Send;

    fn create_user_with_business(
        &self,
        phone: &str,
        full_name: &str,
        password_hash: &str,
        business_name: &str,
    ) -> impl Future<Output = Result<(Uuid, Uuid), AppError>> + Send;
}

pub trait PolicyRepository: Send + Sync {
    fn load_access_policy(
        &self,
        membership_id: Uuid,
        business_id: Uuid,
    ) -> impl Future<Output = Result<AccessPolicy, AppError>> + Send;
}

pub trait RefreshTokenRepository: Send + Sync {
    fn store(
        &self,
        session: NewRefreshSession,
    ) -> impl Future<Output = Result<(), AppError>> + Send;

    fn find_by_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = Result<Option<RefreshSessionRow>, AppError>> + Send;

    fn revoke_family(&self, family_id: Uuid) -> impl Future<Output = Result<(), AppError>> + Send;

    fn replace(
        &self,
        old_id: Uuid,
        new_session: NewRefreshSession,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
}

pub trait AuditLogger: Send + Sync {
    fn log(&self, entry: AuditEntry) -> impl Future<Output = Result<(), AppError>> + Send;
}

// ---------------------------------------------------------------------------
// Aggregate service holding all ports
// ---------------------------------------------------------------------------

pub struct AuthService<U, P, R, A, PH, TS, RTS>
where
    U: UserRepository,
    P: PolicyRepository,
    R: RefreshTokenRepository,
    A: AuditLogger,
    PH: PasswordHasher,
    TS: TokenService,
    RTS: RefreshTokenService,
{
    pub users: U,
    pub policies: P,
    pub refresh_repo: R,
    pub audit: A,
    pub password_hasher: PH,
    pub token_service: TS,
    pub refresh_token_service: RTS,
    pub refresh_token_ttl: chrono::Duration,
}

impl<U, P, R, A, PH, TS, RTS> AuthService<U, P, R, A, PH, TS, RTS>
where
    U: UserRepository,
    P: PolicyRepository,
    R: RefreshTokenRepository,
    A: AuditLogger,
    PH: PasswordHasher,
    TS: TokenService,
    RTS: RefreshTokenService,
{
    pub async fn login(&self, req: LoginRequest) -> Result<LoginResponse, AppError> {
        let user = self
            .users
            .find_by_phone(req.phone_number.as_str())
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if !self
            .password_hasher
            .verify(&req.password, &user.password_hash)?
        {
            return Err(AuthError::InvalidCredentials.into());
        }

        if !user.is_active {
            return Err(AuthError::InactiveUser.into());
        }

        let business = self
            .users
            .find_business(req.business_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if !business.is_active {
            return Err(AuthError::InactiveBusiness.into());
        }

        let membership = self
            .users
            .find_membership(user.id, req.business_id)
            .await?
            .ok_or(AuthError::MembershipNotFound)?;

        if !membership.is_active {
            return Err(AuthError::InactiveMembership.into());
        }

        let policy = self
            .policies
            .load_access_policy(membership.id, membership.business_id)
            .await?;

        let now = Utc::now();
        let claims = AuthClaims {
            sub: user.id,
            business_id: membership.business_id,
            membership_id: membership.id,
            auth_version: membership.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };

        let access_token = self.token_service.issue_access_token(&claims)?;
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        self.refresh_repo
            .store(NewRefreshSession {
                user_id: user.id,
                business_id: membership.business_id,
                family_id,
                token_hash,
                expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let permissions: Vec<String> = policy.role_permissions.iter().cloned().collect();

        self.audit
            .log(AuditEntry {
                business_id: Some(membership.business_id),
                actor_user_id: Some(user.id),
                action: "auth.login".to_string(),
                target_type: Some("user".to_string()),
                target_id: Some(user.id),
                metadata: serde_json::json!({}),
            })
            .await?;

        Ok(LoginResponse {
            user_id: user.id,
            business_id: membership.business_id,
            full_name: user.full_name,
            permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }

    pub async fn refresh(&self, raw_refresh_token: &str) -> Result<RefreshResult, AppError> {
        let token_hash = self.refresh_token_service.hash(raw_refresh_token);

        let session = self
            .refresh_repo
            .find_by_hash(&token_hash)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if session.revoked_at.is_some() {
            tracing::warn!(
                family_id = %session.family_id,
                "refresh token reuse detected — revoking family"
            );
            self.refresh_repo.revoke_family(session.family_id).await?;
            return Err(AuthError::TokenReused.into());
        }

        if session.expires_at < Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }

        let membership = self
            .users
            .find_membership(session.user_id, session.business_id)
            .await?
            .ok_or(AuthError::MembershipNotFound)?;

        if !membership.is_active {
            return Err(AuthError::InactiveMembership.into());
        }

        let now = Utc::now();
        let claims = AuthClaims {
            sub: session.user_id,
            business_id: session.business_id,
            membership_id: membership.id,
            auth_version: membership.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };

        let access_token = self.token_service.issue_access_token(&claims)?;
        let new_raw_refresh = self.refresh_token_service.generate();
        let new_hash = self.refresh_token_service.hash(&new_raw_refresh);

        self.refresh_repo
            .replace(
                session.id,
                NewRefreshSession {
                    user_id: session.user_id,
                    business_id: session.business_id,
                    family_id: session.family_id,
                    token_hash: new_hash,
                    expires_at: now + self.refresh_token_ttl,
                },
            )
            .await?;

        self.audit
            .log(AuditEntry {
                business_id: Some(session.business_id),
                actor_user_id: Some(session.user_id),
                action: "auth.refresh".to_string(),
                target_type: None,
                target_id: None,
                metadata: serde_json::json!({}),
            })
            .await?;

        Ok(RefreshResult {
            tokens: TokenPair {
                access_token,
                refresh_token: new_raw_refresh,
            },
            claims,
        })
    }

    pub async fn identify(
        &self,
        phone_number: &domain::rbac::PhoneNumber,
        password: &str,
    ) -> Result<IdentifyResponse, AppError> {
        let user = self
            .users
            .find_by_phone(phone_number.as_str())
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if !self.password_hasher.verify(password, &user.password_hash)? {
            return Err(AuthError::InvalidCredentials.into());
        }

        if !user.is_active {
            return Err(AuthError::InactiveUser.into());
        }

        let businesses = self.users.list_user_businesses(user.id).await?;

        self.audit
            .log(AuditEntry {
                business_id: None,
                actor_user_id: Some(user.id),
                action: "auth.identify".to_string(),
                target_type: Some("user".to_string()),
                target_id: Some(user.id),
                metadata: serde_json::json!({}),
            })
            .await?;

        Ok(IdentifyResponse {
            user_id: user.id,
            full_name: user.full_name,
            businesses,
        })
    }

    pub async fn register(&self, req: RegisterRequest) -> Result<RegisterResponse, AppError> {
        if req.password.len() < 8 {
            return Err(AuthError::WeakPassword.into());
        }

        if self.users.phone_exists(req.phone_number.as_str()).await? {
            return Err(AuthError::PhoneAlreadyRegistered.into());
        }

        let password_hash = self.password_hasher.hash(&req.password)?;

        let (user_id, business_id) = self
            .users
            .create_user_with_business(
                req.phone_number.as_str(),
                &req.full_name,
                &password_hash,
                &req.business_name,
            )
            .await?;

        let membership = self
            .users
            .find_membership(user_id, business_id)
            .await?
            .ok_or(AuthError::MembershipNotFound)?;

        let policy = self
            .policies
            .load_access_policy(membership.id, membership.business_id)
            .await?;

        let now = Utc::now();
        let claims = AuthClaims {
            sub: user_id,
            business_id: membership.business_id,
            membership_id: membership.id,
            auth_version: membership.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };

        let access_token = self.token_service.issue_access_token(&claims)?;
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        self.refresh_repo
            .store(NewRefreshSession {
                user_id,
                business_id: membership.business_id,
                family_id,
                token_hash,
                expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let permissions: Vec<String> = policy.role_permissions.iter().cloned().collect();

        self.audit
            .log(AuditEntry {
                business_id: Some(membership.business_id),
                actor_user_id: Some(user_id),
                action: "auth.register".to_string(),
                target_type: Some("user".to_string()),
                target_id: Some(user_id),
                metadata: serde_json::json!({}),
            })
            .await?;

        Ok(RegisterResponse {
            user_id,
            business_id: membership.business_id,
            full_name: req.full_name,
            permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }

    pub async fn logout(&self, raw_refresh_token: &str) -> Result<(), AppError> {
        let token_hash = self.refresh_token_service.hash(raw_refresh_token);

        if let Some(session) = self.refresh_repo.find_by_hash(&token_hash).await? {
            self.refresh_repo.revoke_family(session.family_id).await?;

            self.audit
                .log(AuditEntry {
                    business_id: Some(session.business_id),
                    actor_user_id: Some(session.user_id),
                    action: "auth.logout".to_string(),
                    target_type: None,
                    target_id: None,
                    metadata: serde_json::json!({}),
                })
                .await?;
        }

        Ok(())
    }
}
