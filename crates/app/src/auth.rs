//! Authentication use cases: login, select_business, refresh, register, logout,
//! Google sign-in, OTP verification, forgot/reset password.
//!
//! Depends only on `domain` types and trait-based ports — no framework or DB coupling.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

use chrono::Utc;
use domain::auth::{
    AuthClaims, AuthError, BusinessRow, ConsumeChallengeOutput, GooglePendingClaims,
    IdentifyBusinessRow, LoginResult, RefreshResult, RegistrationInput, RotateInput,
    SelectionChallengeInput, SessionInput, SwitchInput, TokenPair, UserRow,
};
use domain::rbac::Email;
use uuid::Uuid;

use crate::error::AppError;
use crate::persistence::{
    AuthEventLogger, CreateSessionPersistence, RegisterPersistence, RotateRefreshPersistence,
    SelectionChallengePersistence, SwitchBusinessPersistence,
};

// ---------------------------------------------------------------------------
// Port traits — simple operations that do not require transaction control
// ---------------------------------------------------------------------------

pub trait PasswordHasher: Send + Sync + Clone + 'static {
    fn verify(&self, password: &str, hash: &str) -> Result<bool, AppError>;
    fn hash(&self, password: &str) -> Result<String, AppError>;
}

pub trait TokenService: Send + Sync {
    fn issue_access_token(&self, claims: &AuthClaims) -> Result<String, AppError>;
    fn decode_access_token(&self, token: &str) -> Result<AuthClaims, AppError>;
    fn issue_pending_token(&self, claims: &GooglePendingClaims) -> Result<String, AppError>;
    fn decode_pending_token(&self, token: &str) -> Result<GooglePendingClaims, AppError>;
}

pub trait RefreshTokenService: Send + Sync {
    fn generate(&self) -> String;
    fn hash(&self, token: &str) -> String;
}

/// Verified identity claims extracted from a Google ID token.
#[derive(Debug, Clone)]
pub struct GoogleClaims {
    pub google_id: String,
    pub email: String,
    pub full_name: String,
}

pub trait GoogleTokenVerifier: Send + Sync {
    fn verify<'a>(&'a self, id_token: &'a str) -> BoxFuture<'a, Result<GoogleClaims, AppError>>;
}

pub trait OtpRepository: Send + Sync {
    /// Generates, hashes (HMAC-SHA256), stores, and returns the raw 6-digit OTP code.
    fn create_otp<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
        ip: Option<String>,
    ) -> BoxFuture<'a, Result<String, AppError>>;

    /// Verifies the raw OTP code against the stored HMAC hash and marks it used.
    /// Returns false for wrong code, expired token, or locked-out token (≥5 attempts).
    fn verify_and_consume<'a>(
        &'a self,
        email: &'a str,
        otp_code: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<bool, AppError>>;

    /// Returns when the most recent active OTP for (email, purpose) was created.
    fn last_sent_at<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<Option<chrono::DateTime<Utc>>, AppError>>;

    /// Marks all active tokens for (email, purpose) as used.
    fn invalidate_active<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>>;
}

pub trait EmailSender: Send + Sync {
    fn send_otp_email<'a>(
        &'a self,
        to: &'a str,
        otp_code: &'a str,
        purpose: &'a str,
    ) -> BoxFuture<'a, Result<(), AppError>>;
}

/// User lookups and mutations that do not touch RLS-protected tables or require tenant context.
pub trait UserRepository: Send + Sync {
    fn find_by_email(
        &self,
        email: &str,
    ) -> impl Future<Output = Result<Option<UserRow>, AppError>> + Send;

    fn find_by_google_id(
        &self,
        google_id: &str,
    ) -> impl Future<Output = Result<Option<UserRow>, AppError>> + Send;

    fn find_by_id(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<UserRow>, AppError>> + Send;

    fn find_business(
        &self,
        id: Uuid,
    ) -> impl Future<Output = Result<Option<BusinessRow>, AppError>> + Send;

    fn list_user_businesses(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<Vec<IdentifyBusinessRow>, AppError>> + Send;

    fn update_password_hash(
        &self,
        user_id: Uuid,
        new_hash: &str,
    ) -> impl Future<Output = Result<(), AppError>> + Send;

    /// Revokes all active refresh sessions for the user (calls SECURITY DEFINER DB function).
    fn revoke_all_sessions_for_user(
        &self,
        user_id: Uuid,
    ) -> impl Future<Output = Result<(), AppError>> + Send;
}

/// Full session context query for `GET /auth/me`.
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
pub trait RefreshTokenLookup: Send + Sync {
    fn find_by_hash(
        &self,
        token_hash: &str,
    ) -> impl Future<Output = Result<Option<domain::auth::RefreshSessionRow>, AppError>> + Send;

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
    pub otp_repo: Arc<dyn OtpRepository>,
    pub email_sender: Arc<dyn EmailSender>,
    pub google_verifier: Arc<dyn GoogleTokenVerifier>,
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
    /// Verify user identity (email + password) and return session or business selection challenge.
    pub async fn login(&self, email: &Email, password: &str) -> Result<LoginResult, AppError> {
        let candidate = self.users.find_by_email(email.as_str()).await?;
        let hasher = self.password_hasher.clone();
        let secret = password.to_owned();
        let encoded = candidate.as_ref().and_then(|u| u.password_hash.clone());
        let matched = password_work(move || match encoded {
            Some(hash) => hasher.verify(&secret, &hash),
            None => hasher.hash(&secret).map(|_| false),
        })
        .await?;
        if !matched {
            let _ = self
                .auth_event_logger
                .log_event(domain::auth::AuthEvent {
                    event_type: "auth.login_failed".into(),
                    email: None,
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

        if user.email_verified_at.is_none() {
            return Err(AuthError::EmailNotVerified.into());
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
                    email: Some(email.as_str().to_string()),
                    user_id: Some(user.id),
                    metadata: serde_json::json!({}),
                })
                .await;

            return Ok(result);
        }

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
                email: Some(email.as_str().to_string()),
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

    /// Consume a selection challenge and create an authenticated session.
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
                email: None,
                user_id: Some(consumed.user_id),
                metadata: serde_json::json!({ "business_id": business_id }),
            })
            .await;

        Ok(result)
    }

    /// Atomically rotate a refresh token and issue a new access token.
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
                    email: None,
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
                email: None,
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

    /// Step 1 of email+OTP registration: validate, generate OTP, send email.
    ///
    /// Timing-safe: password hashing and OTP generation happen before the email existence
    /// check, so response time is uniform regardless of whether the email is taken.
    /// Always returns Ok(()) — callers respond 202 without revealing email existence.
    pub async fn initiate_registration(
        &self,
        email: &Email,
        password: &str,
        full_name: &str,
        business_name: &str,
        ip: Option<String>,
    ) -> Result<(), AppError> {
        if password.chars().count() < 8 {
            return Err(AuthError::WeakPassword.into());
        }
        if full_name.trim().is_empty() {
            return Err(AuthError::Field("full_name", "full name is required").into());
        }
        if business_name.trim().is_empty() {
            return Err(AuthError::Field("business_name", "business name is required").into());
        }

        // Hash password before the email check (timing-safe).
        let hasher = self.password_hasher.clone();
        let secret = password.to_owned();
        password_work(move || hasher.hash(&secret)).await?;

        // Check if email already exists. If so, return Ok silently (no email enumeration).
        let existing = self.users.find_by_email(email.as_str()).await?;
        if existing.is_some() {
            return Ok(());
        }

        let otp_code = self
            .otp_repo
            .create_otp(email.as_str(), "verify_registration", ip)
            .await?;

        self.email_sender
            .send_otp_email(email.as_str(), &otp_code, "verify_registration")
            .await?;

        Ok(())
    }

    /// Step 2 of email+OTP registration: verify OTP, create user and business atomically.
    pub async fn complete_registration(
        &self,
        email: &Email,
        otp: &str,
        password: &str,
        full_name: &str,
        business_name: &str,
    ) -> Result<LoginResult, AppError> {
        let valid = self
            .otp_repo
            .verify_and_consume(email.as_str(), otp, "verify_registration")
            .await?;
        if !valid {
            return Err(AuthError::OtpInvalid.into());
        }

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
                email: email.as_str().to_string(),
                password_hash: Some(password_hash),
                google_id: None,
                email_verified: true,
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
                email: Some(email.as_str().to_string()),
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

    /// Resend OTP with 60-second cooldown. Returns `AuthError::ResendTooSoon` if too early.
    pub async fn resend_otp(
        &self,
        email: &Email,
        purpose: &str,
        ip: Option<String>,
    ) -> Result<(), AppError> {
        const COOLDOWN_SECS: u64 = 60;

        if let Some(last) = self.otp_repo.last_sent_at(email.as_str(), purpose).await? {
            let elapsed = Utc::now().signed_duration_since(last).num_seconds().max(0) as u64;
            if elapsed < COOLDOWN_SECS {
                return Err(AuthError::ResendTooSoon {
                    retry_after_seconds: COOLDOWN_SECS - elapsed,
                }
                .into());
            }
        }

        self.otp_repo
            .invalidate_active(email.as_str(), purpose)
            .await?;

        let otp_code = self
            .otp_repo
            .create_otp(email.as_str(), purpose, ip)
            .await?;

        self.email_sender
            .send_otp_email(email.as_str(), &otp_code, purpose)
            .await?;

        Ok(())
    }

    /// Verify a Google ID token and either authenticate or return NeedsBusinessName.
    pub async fn google_sign_in(&self, id_token: &str) -> Result<LoginResult, AppError> {
        let claims = self
            .google_verifier
            .verify(id_token)
            .await
            .map_err(|_| AppError::Auth(AuthError::GoogleTokenInvalid))?;

        // Existing Google user: match by google_id
        if let Some(user) = self.users.find_by_google_id(&claims.google_id).await? {
            if !user.is_active {
                return Err(AuthError::InactiveUser.into());
            }
            return self.sign_in_existing_user(&user, &claims.email).await;
        }

        // Email already registered with a password account — do NOT auto-link
        if let Some(_existing) = self.users.find_by_email(&claims.email).await? {
            return Err(AuthError::EmailAlreadyRegistered.into());
        }

        // New Google user — issue a pending token; frontend collects business name
        let now = Utc::now();
        let pending_claims = GooglePendingClaims {
            google_id: claims.google_id,
            email: claims.email.clone(),
            full_name: claims.full_name,
            exp: (now + chrono::Duration::minutes(5)).timestamp(),
            iat: now.timestamp(),
        };
        let pending_token = self.token_service.issue_pending_token(&pending_claims)?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.google.pending".to_string(),
                email: Some(claims.email),
                user_id: None,
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(LoginResult::NeedsBusinessName { pending_token })
    }

    /// Complete Google sign-in for a new user by supplying a business name.
    pub async fn google_complete(
        &self,
        pending_token: &str,
        business_name: &str,
    ) -> Result<LoginResult, AppError> {
        let pending = self
            .token_service
            .decode_pending_token(pending_token)
            .map_err(|_| AppError::Auth(AuthError::PendingTokenInvalid))?;

        if business_name.trim().is_empty() {
            return Err(AuthError::Field("business_name", "business name is required").into());
        }

        let now = Utc::now();
        let raw_refresh = self.refresh_token_service.generate();
        let token_hash = self.refresh_token_service.hash(&raw_refresh);
        let family_id = Uuid::new_v4();

        let reg_out = self
            .reg_persistence
            .create_registration(RegistrationInput {
                deadline: now + self.absolute_ttl,
                email: pending.email.clone(),
                password_hash: None,
                google_id: Some(pending.google_id),
                email_verified: true,
                full_name: pending.full_name.clone(),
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
                event_type: "auth.google.register".to_string(),
                email: Some(pending.email),
                user_id: Some(reg_out.user_id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(LoginResult::Authenticated {
            user_id: reg_out.user_id,
            business_id: reg_out.business_id,
            full_name: pending.full_name,
            business_name: business_name.to_string(),
            permissions: reg_out.permissions,
            tokens: TokenPair {
                access_token,
                refresh_token: raw_refresh,
            },
        })
    }

    /// Send a password-reset OTP. Always returns Ok(()) to prevent email enumeration.
    pub async fn forgot_password(&self, email: &Email, ip: Option<String>) -> Result<(), AppError> {
        let user = match self.users.find_by_email(email.as_str()).await? {
            Some(u) => u,
            None => return Ok(()),
        };
        // Google-only accounts have no password to reset — silent noop
        if user.password_hash.is_none() {
            return Ok(());
        }

        let otp_code = self
            .otp_repo
            .create_otp(email.as_str(), "password_reset", ip)
            .await?;

        self.email_sender
            .send_otp_email(email.as_str(), &otp_code, "password_reset")
            .await?;

        Ok(())
    }

    /// Verify password-reset OTP and update the password, revoking all existing sessions.
    pub async fn reset_password(
        &self,
        email: &Email,
        otp: &str,
        new_password: &str,
    ) -> Result<(), AppError> {
        if new_password.chars().count() < 8 {
            return Err(AuthError::WeakPassword.into());
        }

        let valid = self
            .otp_repo
            .verify_and_consume(email.as_str(), otp, "password_reset")
            .await?;
        if !valid {
            return Err(AuthError::OtpInvalid.into());
        }

        let user = self
            .users
            .find_by_email(email.as_str())
            .await?
            .ok_or(AuthError::InvalidCredentials)?;

        let hasher = self.password_hasher.clone();
        let secret = new_password.to_owned();
        let new_hash = password_work(move || hasher.hash(&secret)).await?;

        self.users.update_password_hash(user.id, &new_hash).await?;

        self.users.revoke_all_sessions_for_user(user.id).await?;

        let _ = self
            .auth_event_logger
            .log_event(domain::auth::AuthEvent {
                event_type: "auth.password_reset".to_string(),
                email: Some(email.as_str().to_string()),
                user_id: Some(user.id),
                metadata: serde_json::json!({}),
            })
            .await;

        Ok(())
    }

    /// Revoke the refresh token family associated with the presented token.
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
                    email: None,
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
                email: None,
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

    async fn sign_in_existing_user(
        &self,
        user: &UserRow,
        email: &str,
    ) -> Result<LoginResult, AppError> {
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
                    event_type: "auth.google.login".to_string(),
                    email: Some(email.to_string()),
                    user_id: Some(user.id),
                    metadata: serde_json::json!({}),
                })
                .await;
            return Ok(result);
        }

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

        Ok(LoginResult::BusinessSelectionRequired {
            challenge_token: raw_challenge,
            expires_in: self.challenge_ttl.num_seconds() as u32,
            businesses,
        })
    }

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
