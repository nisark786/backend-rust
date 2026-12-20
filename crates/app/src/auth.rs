//! Authentication use cases: login, refresh, register, identify, logout.
//!
//! Depends only on `domain` types and trait-based ports — no framework or DB coupling.
//! Each use case that requires atomic multi-table persistence delegates to a dedicated
//! port trait (see `crate::persistence`). The service never opens transactions.

use std::future::Future;

use chrono::Utc;
use domain::auth::{
    AuthClaims, AuthError, BusinessRow, IdentifyBusinessRow, IdentifyResponse, LoginResponse,
    RefreshResult, RegisterResponse, RegistrationInput, RotateInput, SessionInput, TokenPair,
    UserRow,
};
use uuid::Uuid;

use crate::error::AppError;
use crate::persistence::{
    AuthEventLogger, CreateSessionPersistence, RegisterPersistence, RotateRefreshPersistence,
};

// ---------------------------------------------------------------------------
// Retained port traits — simple operations that do not require transaction control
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

/// User lookups that do not touch RLS-protected tables or require tenant context.
pub trait UserRepository: Send + Sync {
    fn find_by_phone(
        &self,
        phone: &str,
    ) -> impl Future<Output = Result<Option<UserRow>, AppError>> + Send;

    fn find_business(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<BusinessRow>, AppError>> + Send;

    /// List businesses a user belongs to. Infra sets app.current_user_id context
    /// inside a short transaction so the user_businesses_select RLS policy applies.
    fn list_user_businesses(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<Vec<IdentifyBusinessRow>, AppError>> + Send;
}

/// Refresh token lookups and family revocation.
/// `find_by_hash` uses the permissive `refresh_read` SELECT policy (no context).
/// `revoke_family` requires the session's business_id to set tenant context for UPDATE.
pub trait RefreshTokenLookup: Send + Sync {
    fn find_by_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = Result<Option<domain::auth::RefreshSessionRow>, AppError>> + Send;

    /// Revoke all tokens in a family. Uses business_id to set tenant context for the
    /// UPDATE, ensuring the refresh_update RLS policy is satisfied.
    fn revoke_family(
        &self,
        family_id: Uuid,
        user_id: Uuid,
        business_id: Uuid,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
}

// ---------------------------------------------------------------------------
// AuthService — composes all ports
// ---------------------------------------------------------------------------

pub struct AuthService<U, REG, CS, ROT, REV, PH, TS, RTS, AEL>
where
    U: UserRepository,
    REG: RegisterPersistence,
    CS: CreateSessionPersistence,
    ROT: RotateRefreshPersistence,
    REV: RefreshTokenLookup,
    PH: PasswordHasher,
    TS: TokenService,
    RTS: RefreshTokenService,
    AEL: AuthEventLogger,
{
    pub users: U,
    pub reg_persistence: REG,
    pub session_persistence: CS,
    pub rotate_persistence: ROT,
    pub refresh_lookup: REV,
    pub password_hasher: PH,
    pub token_service: TS,
    pub refresh_token_service: RTS,
    pub auth_event_logger: AEL,
    pub refresh_token_ttl: chrono::Duration,
}

impl<U, REG, CS, ROT, REV, PH, TS, RTS, AEL> AuthService<U, REG, CS, ROT, REV, PH, TS, RTS, AEL>
where
    U: UserRepository,
    REG: RegisterPersistence,
    CS: CreateSessionPersistence,
    ROT: RotateRefreshPersistence,
    REV: RefreshTokenLookup,
    PH: PasswordHasher,
    TS: TokenService,
    RTS: RefreshTokenService,
    AEL: AuthEventLogger,
{
    /// Verify user identity and create an authenticated session.
    ///
    /// Password verification, business status check, and all membership/session
    /// persistence happen in this call. The session INSERT and tenant audit log
    /// are written atomically inside `session_persistence.create_session`.
    pub async fn login(
        &self,
        phone_number: &domain::rbac::PhoneNumber,
        password: &str,
        business_id: Uuid,
    ) -> Result<LoginResponse, AppError> {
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

        let business = self
            .users
            .find_business(business_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if !business.is_active {
            return Err(AuthError::InactiveBusiness.into());
        }

        let now = Utc::now();
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        let session_out = self
            .session_persistence
            .create_session(SessionInput {
                user_id: user.id,
                business_id,
                token_hash,
                family_id,
                expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let claims = AuthClaims {
            sub: user.id,
            business_id,
            membership_id: session_out.membership_id,
            auth_version: session_out.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };
        let access_token = self.token_service.issue_access_token(&claims)?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.login".to_string(),
                phone_number: Some(phone_number.as_str().to_string()),
                user_id: Some(user.id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(LoginResponse {
            user_id: user.id,
            business_id,
            full_name: user.full_name,
            permissions: session_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }

    /// Atomically rotate a refresh token and issue a new access token.
    ///
    /// Token reuse (revoked token presented) triggers family revocation and returns
    /// `TokenReused`. Concurrent rotation attempts serialise safely via SELECT FOR UPDATE
    /// inside the rotation persistence.
    pub async fn refresh(&self, raw_refresh_token: &str) -> Result<RefreshResult, AppError> {
        let token_hash = self.refresh_token_service.hash(raw_refresh_token);

        let session = self
            .refresh_lookup
            .find_by_hash(&token_hash)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if session.revoked_at.is_some() {
            tracing::warn!(
                family_id = %session.family_id,
                "refresh token reuse detected — revoking family"
            );
            self.refresh_lookup
                .revoke_family(session.family_id, session.user_id, session.business_id)
                .await?;
            let _ = self
                .auth_event_logger
                .log_event(domain::auth::AuthEvent {
                    event_type: "auth.token_reuse".to_string(),
                    phone_number: None,
                    user_id: Some(session.user_id),
                    metadata: serde_json::json!({ "family_id": session.family_id }),
                })
                .await;
            return Err(AuthError::TokenReused.into());
        }

        if session.expires_at < Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }

        let now = Utc::now();
        let new_raw_refresh = self.refresh_token_service.generate();
        let new_hash = self.refresh_token_service.hash(&new_raw_refresh);
        let new_family_id = session.family_id;

        let rotate_out = self
            .rotate_persistence
            .rotate_refresh(RotateInput {
                old_session_id: session.id,
                business_id: session.business_id,
                new_token_hash: new_hash,
                new_family_id,
                new_expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let claims = AuthClaims {
            sub: session.user_id,
            business_id: session.business_id,
            membership_id: rotate_out.membership_id,
            auth_version: rotate_out.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };
        let access_token = self.token_service.issue_access_token(&claims)?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.refresh".to_string(),
                phone_number: None,
                user_id: Some(session.user_id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(RefreshResult {
            tokens: TokenPair {
                access_token,
                refresh_token: new_raw_refresh,
            },
            claims,
        })
    }

    /// Create a new user, business, and initial authenticated session in one atomic operation.
    ///
    /// Password hashing happens before the transaction opens. Phone uniqueness is enforced
    /// by the DB unique constraint; `PhoneAlreadyRegistered` is returned on conflict.
    pub async fn register(
        &self,
        phone_number: &domain::rbac::PhoneNumber,
        password: &str,
        full_name: &str,
        business_name: &str,
    ) -> Result<RegisterResponse, AppError> {
        if password.chars().count() < 8 {
            return Err(AuthError::WeakPassword.into());
        }

        let password_hash = self.password_hasher.hash(password)?;

        let now = Utc::now();
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        let reg_out = self
            .reg_persistence
            .create_registration(RegistrationInput {
                phone_number: phone_number.as_str().to_string(),
                password_hash,
                full_name: full_name.to_string(),
                business_name: business_name.to_string(),
                token_hash,
                family_id,
                expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let claims = AuthClaims {
            sub: reg_out.user_id,
            business_id: reg_out.business_id,
            membership_id: reg_out.membership_id,
            auth_version: reg_out.auth_version,
            exp: (now + chrono::Duration::minutes(15)).timestamp(),
            iat: now.timestamp(),
        };
        let access_token = self.token_service.issue_access_token(&claims)?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.register".to_string(),
                phone_number: Some(phone_number.as_str().to_string()),
                user_id: Some(reg_out.user_id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(RegisterResponse {
            user_id: reg_out.user_id,
            business_id: reg_out.business_id,
            full_name: full_name.to_string(),
            permissions: reg_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }

    /// Identify a user and list their businesses. Used by the legacy identify endpoint
    /// (removed in Batch 0B). Logs to auth_events (no tenant context required).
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

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.identify".to_string(),
                phone_number: Some(phone_number.as_str().to_string()),
                user_id: Some(user.id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(IdentifyResponse {
            user_id: user.id,
            full_name: user.full_name,
            businesses,
        })
    }

    /// Revoke the refresh token family associated with the presented token.
    /// Unknown tokens are silently ignored (idempotent logout).
    pub async fn logout(&self, raw_refresh_token: &str) -> Result<(), AppError> {
        let token_hash = self.refresh_token_service.hash(raw_refresh_token);

        if let Some(session) = self.refresh_lookup.find_by_hash(&token_hash).await? {
            self.refresh_lookup
                .revoke_family(session.family_id, session.user_id, session.business_id)
                .await?;

            let _ = self
                .auth_event_logger
                .log_event(domain::auth::AuthEvent {
                    event_type: "auth.logout".to_string(),
                    phone_number: None,
                    user_id: Some(session.user_id),
                    metadata: serde_json::json!({}),
                })
                .await;
        }

        Ok(())
    }
}
