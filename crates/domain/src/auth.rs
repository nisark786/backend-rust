//! Authentication domain types: JWT claims, token pairs, and auth-specific errors.
//!
//! Pure value types — no I/O, no framework dependency.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthClaims {
    pub session_id: Uuid,
    pub sub: Uuid,
    pub business_id: Uuid,
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub exp: i64,
    pub iat: i64,
}

/// Short-lived JWT (5-min TTL) holding verified Google identity claims.
/// Signed with JWT_SECRET. Used for the Google "needs business name" pending flow.
/// Never stored in DB — avoids orphaned partial user rows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GooglePendingClaims {
    pub google_id: String,
    pub email: String,
    pub full_name: String,
    pub exp: i64,
    pub iat: i64,
}

#[derive(Debug, Clone)]
pub struct TokenPair {
    pub access_token: String,
    pub refresh_token: String,
}

/// Discriminated result returned by `AuthService::login`, `AuthService::google_sign_in`,
/// and `AuthService::select_business`.
#[derive(Debug, Clone)]
pub enum LoginResult {
    Authenticated {
        user_id: Uuid,
        business_id: Uuid,
        full_name: String,
        business_name: String,
        permissions: Vec<String>,
        tokens: TokenPair,
    },
    BusinessSelectionRequired {
        /// Hex encoding of 32 raw random bytes. Client presents this in `POST /auth/select-business`.
        challenge_token: String,
        /// Seconds until the challenge expires (300 = 5 minutes).
        expires_in: u32,
        businesses: Vec<IdentifyBusinessRow>,
    },
    /// New Google sign-in user: needs to supply a business name before account creation.
    /// Contains a short-lived signed JWT (5-min TTL) with verified Google identity.
    NeedsBusinessName { pending_token: String },
}

#[derive(Debug, Clone)]
pub struct RefreshResult {
    pub tokens: TokenPair,
    pub claims: AuthClaims,
}

#[derive(Debug, Clone)]
pub struct UserRow {
    pub id: Uuid,
    pub email: String,
    pub full_name: String,
    /// None = Google-only account; never attempt password verification against None.
    pub password_hash: Option<String>,
    pub is_active: bool,
    pub email_verified_at: Option<DateTime<Utc>>,
    pub google_id: Option<String>,
}

#[derive(Debug, Clone)]
pub struct BusinessRow {
    pub id: Uuid,
    pub name: String,
    pub is_active: bool,
}

#[derive(Debug, Clone)]
pub struct MembershipRow {
    pub id: Uuid,
    pub business_id: Uuid,
    pub user_id: Uuid,
    pub is_active: bool,
    pub all_locations: bool,
    pub auth_version: i32,
}

#[derive(Debug, Clone)]
pub struct RefreshSessionRow {
    pub id: Uuid,
    pub user_id: Uuid,
    pub business_id: Uuid,
    pub family_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
    pub revoked_at: Option<DateTime<Utc>>,
    pub replaced_by_id: Option<Uuid>,
}

#[derive(Debug, Clone)]
pub struct NewRefreshSession {
    pub user_id: Uuid,
    pub business_id: Uuid,
    pub family_id: Uuid,
    pub token_hash: String,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone)]
pub struct AuditEntry {
    pub business_id: Option<Uuid>,
    pub actor_user_id: Option<Uuid>,
    pub action: String,
    pub target_type: Option<String>,
    pub target_id: Option<Uuid>,
    pub metadata: serde_json::Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct IdentifyBusinessRow {
    pub id: Uuid,
    pub name: String,
}

#[derive(Debug, Clone)]
pub struct RegisterRequest {
    pub email: String,
    pub password: String,
    pub full_name: String,
    pub business_name: String,
}

/// Input for the atomic selection challenge persistence operation.
#[derive(Debug, Clone)]
pub struct SelectionChallengeInput {
    pub user_id: Uuid,
    /// SHA-256 hex hash of the raw challenge token.
    pub challenge_hash: String,
    pub expires_at: DateTime<Utc>,
}

/// Output from atomically consuming a selection challenge.
#[derive(Debug, Clone)]
pub struct ConsumeChallengeOutput {
    pub user_id: Uuid,
}

/// Input for the atomic registration persistence operation.
#[derive(Debug, Clone)]
pub struct RegistrationInput {
    pub deadline: DateTime<Utc>,
    pub email: String,
    /// None = Google-only account.
    pub password_hash: Option<String>,
    pub google_id: Option<String>,
    /// Whether to set email_verified_at = NOW() (true for OTP-verified and Google sign-in).
    pub email_verified: bool,
    pub full_name: String,
    pub business_name: String,
    /// SHA-256 hex hash of the generated refresh token.
    pub token_hash: String,
    pub family_id: Uuid,
    pub expires_at: DateTime<Utc>,
}

/// Output from the atomic registration persistence operation.
#[derive(Debug, Clone)]
pub struct RegistrationOutput {
    pub user_id: Uuid,
    pub business_id: Uuid,
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub is_owner: bool,
    pub permissions: Vec<String>,
    pub session_id: Uuid,
}

/// Input for the atomic session creation persistence operation (post-login).
#[derive(Debug, Clone)]
pub struct SessionInput {
    pub deadline: DateTime<Utc>,
    pub challenge: Option<String>,
    pub user_id: Uuid,
    pub business_id: Uuid,
    /// SHA-256 hex hash of the generated refresh token.
    pub token_hash: String,
    pub family_id: Uuid,
    pub expires_at: DateTime<Utc>,
}

/// Output from the atomic session creation persistence operation.
#[derive(Debug, Clone)]
pub struct SessionOutput {
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub is_owner: bool,
    pub all_locations: bool,
    pub permissions: Vec<String>,
    pub session_id: Uuid,
}

/// Input for the atomic refresh token rotation persistence operation.
#[derive(Debug, Clone)]
pub struct RotateInput {
    pub old_session_id: Uuid,
    /// Business context needed to set app.current_business_id before locked UPDATE.
    pub business_id: Uuid,
    pub new_token_hash: String,
    pub new_family_id: Uuid,
    pub new_expires_at: DateTime<Utc>,
}

/// Output from the atomic refresh rotation persistence operation.
#[derive(Debug, Clone)]
pub struct RotateOutput {
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub new_session_id: Uuid,
}

/// Input for the atomic business-switch persistence operation.
#[derive(Debug, Clone)]
pub struct SwitchInput {
    pub old_session_id: Uuid,
    pub user_id: Uuid,
    pub old_business_id: Uuid,
    pub old_family_id: Uuid,
    pub new_business_id: Uuid,
    pub new_token_hash: String,
    pub new_family_id: Uuid,
    pub new_expires_at: DateTime<Utc>,
}

/// Output from the atomic business-switch persistence operation.
#[derive(Debug, Clone)]
pub struct SwitchOutput {
    pub full_name: String,
    pub business_name: String,
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub new_session_id: Uuid,
    pub permissions: Vec<String>,
}

/// A global authentication event written to auth_events (no RLS).
#[derive(Debug, Clone)]
pub struct AuthEvent {
    pub event_type: String,
    pub email: Option<String>,
    pub user_id: Option<Uuid>,
    pub metadata: serde_json::Value,
}

/// Full session context returned by `GET /auth/me`.
#[derive(Debug, Clone, Serialize)]
pub struct MeResponse {
    pub allowed_location_ids: Vec<String>,
    pub user_id: Uuid,
    pub full_name: String,
    pub business_id: Uuid,
    pub business_name: String,
    pub membership_id: Uuid,
    pub auth_version: i32,
    pub is_owner: bool,
    pub all_locations: bool,
    pub permissions: Vec<String>,
    pub businesses: Vec<IdentifyBusinessRow>,
}

#[derive(Debug, Clone, thiserror::Error)]
pub enum AuthError {
    #[error("{1}")]
    Field(&'static str, &'static str),
    #[error("invalid credentials")]
    InvalidCredentials,
    #[error("user account is inactive")]
    InactiveUser,
    #[error("business membership is inactive")]
    InactiveMembership,
    #[error("business is inactive")]
    InactiveBusiness,
    #[error("token has expired")]
    TokenExpired,
    #[error("token has been revoked")]
    TokenRevoked,
    #[error("token reuse detected — family revoked")]
    TokenReused,
    #[error("membership not found")]
    MembershipNotFound,
    #[error("email is already registered")]
    EmailAlreadyRegistered,
    #[error("password must be at least 8 characters")]
    WeakPassword,
    #[error("selection challenge is invalid, expired, or already used")]
    ChallengeInvalid,
    #[error("email address has not been verified")]
    EmailNotVerified,
    #[error("OTP is invalid or has expired")]
    OtpInvalid,
    #[error("Google sign-in token is invalid")]
    GoogleTokenInvalid,
    #[error("OTP was sent too recently; retry after {retry_after_seconds} seconds")]
    ResendTooSoon { retry_after_seconds: u64 },
    #[error("pending token is invalid or expired")]
    PendingTokenInvalid,
}
