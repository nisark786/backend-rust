//! Authentication use cases: login, select_business, refresh, register, logout.
//!
//! Depends only on `domain` types and trait-based ports — no framework or DB coupling.
//! Each use case that requires atomic multi-table persistence delegates to a dedicated
//! port trait (see `crate::persistence`). The service never opens transactions.

use std::future::Future;

use chrono::Utc;
use domain::auth::{
    AuthClaims, AuthError, BusinessRow, ConsumeChallengeOutput, IdentifyBusinessRow, LoginResult,
    RefreshResult, RegistrationInput, RotateInput, SelectionChallengeInput, SessionInput,
    SwitchInput, TokenPair, UserRow,
};
use uuid::Uuid;

use crate::error::AppError;
use crate::persistence::{
    AuthEventLogger, CreateSessionPersistence, RegisterPersistence, RotateRefreshPersistence,
    SelectionChallengePersistence, SwitchBusinessPersistence,
};

// ---------------------------------------------------------------------------
// Retained port traits — simple operations that do not require transaction control
// ---------------------------------------------------------------------------

pub trait PasswordHasher: Send + Sync + Clone + 'static {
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

    fn find_by_id(
        &self,
        id: Uuid,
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

/// Full session context query for `GET /auth/me`.
///
/// Uses separate transactions for tenant access and membership discovery.
pub trait MeRepository: Send + Sync {
    fn get_me(
        &self,
        user_id: Uuid,
        business_id: Uuid,
        membership_id: Uuid,
        session_id: Uuid,
        auth_version: i32,
    ) -> impl Future<Output = Result<domain::auth::MeResponse, AppError>> + Send;
}

/// Refresh token lookups and family revocation.
/// `find_by_hash` uses the restricted session resolver before tenant selection.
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

pub struct AuthService<U, REG, CS, ROT, REV, PH, TS, RTS, AEL, SCP, SWB>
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
    SCP: SelectionChallengePersistence,
    SWB: SwitchBusinessPersistence,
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
    pub selection_challenge_persistence: SCP,
    pub switch_persistence: SWB,
    pub access_ttl: chrono::Duration,
    pub absolute_ttl: chrono::Duration,
    pub challenge_ttl: chrono::Duration,
    pub refresh_token_ttl: chrono::Duration,
}

impl<U, REG, CS, ROT, REV, PH, TS, RTS, AEL, SCP, SWB>
    AuthService<U, REG, CS, ROT, REV, PH, TS, RTS, AEL, SCP, SWB>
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
    SCP: SelectionChallengePersistence,
    SWB: SwitchBusinessPersistence,
{
    /// Verify user identity and return either an authenticated session (single business)
    /// or a business selection challenge (multiple businesses).
    ///
    /// For single-business users, session creation is atomic inside
    /// `session_persistence.create_session`. For multi-business users, a challenge is
    /// issued that the client must present to `POST /auth/select-business`.
    pub async fn login(
        &self,
        phone_number: &domain::rbac::PhoneNumber,
        password: &str,
    ) -> Result<LoginResult, AppError> {
        let candidate = self.users.find_by_phone(phone_number.as_str()).await?;
        let hasher = self.password_hasher.clone();
        let secret = password.to_owned();
        let encoded = candidate.as_ref().map(|u| u.password_hash.clone());
        let matched = password_work(move || match encoded {
            Some(hash) => hasher.verify(&secret, &hash),
            // An unknown account still incurs the configured password workload.
            None => hasher.hash(&secret).map(|_| false),
        })
        .await?;
        if !matched {
            let _ = self
                .auth_event_logger
                .log_event(domain::auth::AuthEvent {
                    event_type: "auth.login_failed".into(),
                    phone_number: None,
                    user_id: candidate.as_ref().map(|u| u.id),
                    metadata: serde_json::json!({}),
                })
                .await;
            return Err(AuthError::InvalidCredentials.into());
        }
        let user = candidate.ok_or(AuthError::InvalidCredentials)?;

        if !user.is_active {
            return Err(AuthError::InactiveUser.into());
        }

        let businesses = self.users.list_user_businesses(user.id).await?;

        if businesses.is_empty() {
            return Err(AuthError::MembershipNotFound.into());
        }

        if businesses.len() == 1 {
            let biz = &businesses[0];
            let result = self
                .create_authenticated_session(user.id, biz.id, &user.full_name, &biz.name, None)
                .await?;

            let _ = self
                .auth_event_logger
                .log_event(domain::auth::AuthEvent {
                    event_type: "auth.login".to_string(),
                    phone_number: Some(phone_number.as_str().to_string()),
                    user_id: Some(user.id),
                    metadata: serde_json::json!({}),
                })
                .await;

            return Ok(result);
        }

        // Multiple businesses — issue a selection challenge
        let raw_challenge = self.refresh_token_service.generate();
        let challenge_hash = self.refresh_token_service.hash(&raw_challenge);
        let now = Utc::now();

        self.selection_challenge_persistence
            .issue_challenge(SelectionChallengeInput {
                user_id: user.id,
                challenge_hash,
                expires_at: now + self.challenge_ttl,
            })
            .await?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.login.challenge_issued".to_string(),
                phone_number: Some(phone_number.as_str().to_string()),
                user_id: Some(user.id),
                metadata: serde_json::json!({ "business_count": businesses.len() }),
            })
            .await;

        Ok(LoginResult::BusinessSelectionRequired {
            challenge_token: raw_challenge,
            expires_in: self.challenge_ttl.num_seconds() as u32,
            businesses,
        })
    }

    /// Consume a selection challenge and create an authenticated session in the
    /// chosen business. The challenge is single-use; concurrent attempts are safe
    /// because the UPDATE CTE in infra is atomic.
    pub async fn select_business(
        &self,
        challenge_token: &str,
        business_id: Uuid,
    ) -> Result<LoginResult, AppError> {
        let challenge_hash = self.refresh_token_service.hash(challenge_token);

        let consumed: ConsumeChallengeOutput = self
            .selection_challenge_persistence
            .resolve_challenge(&challenge_hash)
            .await?
            .ok_or(AuthError::ChallengeInvalid)?;

        let user = self
            .users
            .find_by_id(consumed.user_id)
            .await?
            .ok_or_else(|| {
                AppError::Internal("user not found during challenge selection".into())
            })?;

        if !user.is_active {
            return Err(AuthError::InactiveUser.into());
        }
        let business = self
            .users
            .find_business(business_id)
            .await?
            .ok_or(AuthError::MembershipNotFound)?;

        if !business.is_active {
            return Err(AuthError::InactiveBusiness.into());
        }

        let member_businesses = self.users.list_user_businesses(consumed.user_id).await?;
        if !member_businesses.iter().any(|b| b.id == business_id) {
            return Err(AuthError::MembershipNotFound.into());
        }

        let result = self
            .create_authenticated_session(
                consumed.user_id,
                business_id,
                &user.full_name,
                &business.name,
                Some(challenge_hash),
            )
            .await?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.select_business".to_string(),
                phone_number: None,
                user_id: Some(consumed.user_id),
                metadata: serde_json::json!({ "business_id": business_id }),
            })
            .await;

        Ok(result)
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

        let user = self
            .users
            .find_by_id(session.user_id)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;
        if !user.is_active {
            return Err(AuthError::InactiveUser.into());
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
            session_id: rotate_out.new_session_id,
            sub: session.user_id,
            business_id: session.business_id,
            membership_id: rotate_out.membership_id,
            auth_version: rotate_out.auth_version,
            exp: (now + self.access_ttl).timestamp(),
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
    ) -> Result<LoginResult, AppError> {
        if password.chars().count() < 8 {
            return Err(AuthError::WeakPassword.into());
        }

        let hasher = self.password_hasher.clone();
        let secret = password.to_owned();
        let password_hash = password_work(move || hasher.hash(&secret)).await?;

        let now = Utc::now();
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        let reg_out = self
            .reg_persistence
            .create_registration(RegistrationInput {
                deadline: now + self.absolute_ttl,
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
            session_id: reg_out.session_id,
            sub: reg_out.user_id,
            business_id: reg_out.business_id,
            membership_id: reg_out.membership_id,
            auth_version: reg_out.auth_version,
            exp: (now + self.access_ttl).timestamp(),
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

        Ok(LoginResult::Authenticated {
            user_id: reg_out.user_id,
            business_id: reg_out.business_id,
            full_name: full_name.to_string(),
            business_name: business_name.to_string(),
            permissions: reg_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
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

    /// Replace the current session while retaining the browser family.
    pub async fn switch_business(
        &self,
        raw_refresh_token: &str,
        target_business_id: Uuid,
    ) -> Result<LoginResult, AppError> {
        let token_hash = self.refresh_token_service.hash(raw_refresh_token);

        let session = self
            .refresh_lookup
            .find_by_hash(&token_hash)
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        if session.revoked_at.is_some() {
            return Err(AuthError::TokenRevoked.into());
        }

        if session.expires_at < Utc::now() {
            return Err(AuthError::TokenExpired.into());
        }

        let now = Utc::now();
        let new_raw_refresh = self.refresh_token_service.generate();
        let new_hash = self.refresh_token_service.hash(&new_raw_refresh);
        let new_family_id = session.family_id;

        let switch_out = self
            .switch_persistence
            .switch_business(SwitchInput {
                old_session_id: session.id,
                user_id: session.user_id,
                old_business_id: session.business_id,
                old_family_id: session.family_id,
                new_business_id: target_business_id,
                new_token_hash: new_hash,
                new_family_id,
                new_expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let claims = AuthClaims {
            session_id: switch_out.new_session_id,
            sub: session.user_id,
            business_id: target_business_id,
            membership_id: switch_out.membership_id,
            auth_version: switch_out.auth_version,
            exp: (now + self.access_ttl).timestamp(),
            iat: now.timestamp(),
        };
        let access_token = self.token_service.issue_access_token(&claims)?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.switch_business".to_string(),
                phone_number: None,
                user_id: Some(session.user_id),
                metadata: serde_json::json!({
                    "from_business_id": session.business_id,
                    "to_business_id": target_business_id,
                }),
            })
            .await;

        Ok(LoginResult::Authenticated {
            user_id: session.user_id,
            business_id: target_business_id,
            full_name: switch_out.full_name,
            business_name: switch_out.business_name,
            permissions: switch_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: new_raw_refresh,
            },
        })
    }

    // ---------------------------------------------------------------------------
    // Private helpers
    // ---------------------------------------------------------------------------

    async fn create_authenticated_session(
        &self,
        user_id: Uuid,
        business_id: Uuid,
        full_name: &str,
        business_name: &str,
        challenge: Option<String>,
    ) -> Result<LoginResult, AppError> {
        let now = Utc::now();
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        let session_out = self
            .session_persistence
            .create_session(SessionInput {
                challenge,
                deadline: now + self.absolute_ttl,
                user_id,
                business_id,
                token_hash,
                family_id,
                expires_at: now + self.refresh_token_ttl,
            })
            .await?;

        let claims = AuthClaims {
            session_id: session_out.session_id,
            sub: user_id,
            business_id,
            membership_id: session_out.membership_id,
            auth_version: session_out.auth_version,
            exp: (now + self.access_ttl).timestamp(),
            iat: now.timestamp(),
        };
        let access_token = self.token_service.issue_access_token(&claims)?;

        Ok(LoginResult::Authenticated {
            user_id,
            business_id,
            full_name: full_name.to_string(),
            business_name: business_name.to_string(),
            permissions: session_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }
}

// Hold admission through completion even if the HTTP request is cancelled.
async fn password_work<T: Send + 'static>(
    job: impl FnOnce() -> Result<T, AppError> + Send + 'static,
) -> Result<T, AppError> {
    static CAP: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(4);
    let permit = CAP
        .acquire()
        .await
        .map_err(|_| AppError::Internal("password queue closed".into()))?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        job()
    })
    .await
    .map_err(|_| AppError::Internal("password worker failed".into()))?
}
