//! HTTP handlers for authentication endpoints.

use app::auth::{AuthService, RefreshTokenLookup, RefreshTokenService};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use domain::auth::{IdentifyBusinessRow, LoginResult, MeResponse};
use domain::rbac::Email;
use serde::{Deserialize, Serialize};
use time::Duration;
use uuid::Uuid;

use crate::error::ApiError;
use crate::extractors::AuthContext;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    pub email: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct SelectBusinessBody {
    pub challenge_token: String,
    pub business_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct SwitchBusinessBody {
    pub business_id: Uuid,
}

#[derive(Debug, Deserialize)]
pub struct InitiateRegistrationBody {
    pub email: String,
    pub password: String,
    pub full_name: String,
    pub business_name: String,
}

#[derive(Debug, Deserialize)]
pub struct VerifyRegistrationBody {
    pub email: String,
    pub otp: String,
    pub password: String,
    pub full_name: String,
    pub business_name: String,
}

#[derive(Debug, Deserialize)]
pub struct ResendOtpBody {
    pub email: String,
    pub purpose: String,
}

#[derive(Debug, Deserialize)]
pub struct GoogleSignInBody {
    pub id_token: String,
}

#[derive(Debug, Deserialize)]
pub struct GoogleCompleteBody {
    pub pending_token: String,
    pub business_name: String,
}

#[derive(Debug, Deserialize)]
pub struct ForgotPasswordBody {
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct ResetPasswordBody {
    pub email: String,
    pub otp: String,
    pub new_password: String,
}

// ---------------------------------------------------------------------------
// Response bodies
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct RefreshResponseBody {
    pub refreshed: bool,
}

#[derive(Debug, Serialize)]
pub struct LogoutResponseBody {
    pub logged_out: bool,
}

#[derive(Debug, Serialize)]
pub struct OtpSentBody {
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct PasswordResetBody {
    pub status: &'static str,
}

/// Serialises as `{ "type": "authenticated", ... }`,
/// `{ "type": "business_selection_required", ... }`, or
/// `{ "type": "needs_business_name", "pending_token": "..." }`.
#[derive(Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum LoginResponseBody {
    Authenticated {
        user_id: Uuid,
        full_name: String,
        business_id: Uuid,
        business_name: String,
        permissions: Vec<String>,
    },
    BusinessSelectionRequired {
        challenge_token: String,
        expires_in: u32,
        businesses: Vec<IdentifyBusinessRow>,
    },
    NeedsBusinessName {
        pending_token: String,
    },
}

// ---------------------------------------------------------------------------
// Service builder
// ---------------------------------------------------------------------------

fn build_auth_service(
    state: &AppState,
) -> AuthService<
    impl app::auth::UserRepository + '_,
    impl app::persistence::RegisterPersistence + '_,
    impl app::persistence::CreateSessionPersistence + '_,
    impl app::persistence::RotateRefreshPersistence + '_,
    impl app::auth::RefreshTokenLookup + '_,
    impl app::auth::PasswordHasher + '_,
    impl app::auth::TokenService + '_,
    impl app::auth::RefreshTokenService + '_,
    impl app::persistence::AuthEventLogger + '_,
    impl app::persistence::SelectionChallengePersistence + '_,
    impl app::persistence::SwitchBusinessPersistence + '_,
> {
    let otp_repo = state
        .otp_repo
        .clone()
        .expect("otp_repo not initialized — set OTP_HMAC_KEY");
    let email_sender = state
        .email_sender
        .clone()
        .expect("email_sender not initialized — set EMAIL_MODE");
    let google_verifier = state
        .google_verifier
        .clone()
        .expect("google_verifier not initialized — set GOOGLE_CLIENT_ID");

    AuthService {
        users: state.user_repo.clone(),
        reg_persistence: state.reg_persistence.clone(),
        session_persistence: state.session_persistence.clone(),
        rotate_persistence: state.rotate_persistence.clone(),
        refresh_lookup: state.refresh_lookup.clone(),
        password_hasher: state.password_hasher.clone(),
        token_service: state.jwt_service.clone(),
        refresh_token_service: state.refresh_token_service.clone(),
        auth_event_logger: state.auth_event_logger.clone(),
        selection_challenge_persistence: state.selection_challenge.clone(),
        switch_persistence: state.switch_persistence.clone(),
        access_ttl: chrono::Duration::seconds(state.settings.access),
        absolute_ttl: chrono::Duration::seconds(state.settings.absolute),
        challenge_ttl: chrono::Duration::seconds(state.settings.challenge),
        refresh_token_ttl: chrono::Duration::seconds(state.settings.inactivity),
        otp_repo,
        email_sender,
        google_verifier,
    }
}

fn build_access_cookie(state: &AppState, token: &str) -> Cookie<'static> {
    let mut builder = Cookie::build(("access_token", token.to_string()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::seconds(state.settings.access));
    if state.settings.secure {
        builder = builder.secure(true);
    }
    builder.build()
}

fn build_refresh_cookie(state: &AppState, token: &str) -> Cookie<'static> {
    let mut builder = Cookie::build(("refresh_token", token.to_string()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/auth")
        .max_age(Duration::seconds(state.settings.inactivity));
    if state.settings.secure {
        builder = builder.secure(true);
    }
    builder.build()
}

fn build_expired_cookie(state: &AppState, name: &str, path: &str) -> Cookie<'static> {
    let mut builder = Cookie::build((name.to_string(), String::new()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path(path.to_string())
        .max_age(Duration::ZERO);
    if state.settings.secure {
        builder = builder.secure(true);
    }
    builder.build()
}

fn set_session_cookies(
    state: &AppState,
    jar: CookieJar,
    tokens: &domain::auth::TokenPair,
) -> CookieJar {
    jar.add(build_access_cookie(state, &tokens.access_token))
        .add(build_refresh_cookie(state, &tokens.refresh_token))
}

fn login_result_to_response(
    state: &AppState,
    jar: CookieJar,
    result: LoginResult,
) -> Result<Response, ApiError> {
    match result {
        LoginResult::Authenticated {
            user_id,
            business_id,
            full_name,
            business_name,
            permissions,
            tokens,
        } => {
            let jar = set_session_cookies(state, jar, &tokens);
            Ok((
                jar,
                Json(LoginResponseBody::Authenticated {
                    user_id,
                    full_name,
                    business_id,
                    business_name,
                    permissions,
                }),
            )
                .into_response())
        }
        LoginResult::BusinessSelectionRequired {
            challenge_token,
            expires_in,
            businesses,
        } => Ok(Json(LoginResponseBody::BusinessSelectionRequired {
            challenge_token,
            expires_in,
            businesses,
        })
        .into_response()),
        LoginResult::NeedsBusinessName { pending_token } => Ok((
            StatusCode::ACCEPTED,
            Json(LoginResponseBody::NeedsBusinessName { pending_token }),
        )
            .into_response()),
    }
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/login
// ---------------------------------------------------------------------------

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    let email = email_input(&body.email, &body.password)?;
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .login(&email, &body.password)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/select-business
// ---------------------------------------------------------------------------

pub async fn select_business(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<SelectBusinessBody>,
) -> Result<Response, ApiError> {
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .select_business(&body.challenge_token, body.business_id)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/switch-business
// ---------------------------------------------------------------------------

pub async fn switch_business(
    State(state): State<AppState>,
    ctx: AuthContext,
    jar: CookieJar,
    Json(body): Json<SwitchBusinessBody>,
) -> Result<Response, ApiError> {
    let refresh_token = jar.get("refresh_token").ok_or(app::error::AppError::Auth(
        domain::auth::AuthError::InvalidCredentials,
    ))?;

    let hash = state.refresh_token_service.hash(refresh_token.value());
    let current =
        state
            .refresh_lookup
            .find_by_hash(&hash)
            .await?
            .ok_or(app::error::AppError::Auth(
                domain::auth::AuthError::TokenRevoked,
            ))?;
    if current.id != ctx.session_id
        || current.user_id != ctx.me.user_id
        || current.business_id != ctx.me.business_id
        || current.revoked_at.is_some()
        || current.expires_at <= chrono::Utc::now()
    {
        return Err(ApiError(app::error::AppError::Auth(
            domain::auth::AuthError::TokenRevoked,
        )));
    }
    if body.business_id == ctx.me.business_id {
        return Ok(Json(LoginResponseBody::Authenticated {
            user_id: ctx.me.user_id,
            full_name: ctx.me.full_name,
            business_id: ctx.me.business_id,
            business_name: ctx.me.business_name,
            permissions: ctx.me.permissions,
        })
        .into_response());
    }
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .switch_business(refresh_token.value(), body.business_id)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/refresh
// ---------------------------------------------------------------------------

pub async fn refresh(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<RefreshResponseBody>), ApiError> {
    let refresh_token = jar.get("refresh_token").ok_or(app::error::AppError::Auth(
        domain::auth::AuthError::InvalidCredentials,
    ))?;

    let auth_service = build_auth_service(&state);
    let result = auth_service
        .refresh(refresh_token.value())
        .await
        .map_err(ApiError::from)?;

    let jar = set_session_cookies(&state, jar, &result.tokens);
    Ok((jar, Json(RefreshResponseBody { refreshed: true })))
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/logout
// ---------------------------------------------------------------------------

pub async fn logout(
    State(state): State<AppState>,
    jar: CookieJar,
) -> Result<(CookieJar, Json<LogoutResponseBody>), ApiError> {
    if let Some(refresh_token) = jar.get("refresh_token") {
        let auth_service = build_auth_service(&state);
        auth_service
            .logout(refresh_token.value())
            .await
            .map_err(ApiError::from)?;
    }

    let jar = jar
        .add(build_expired_cookie(&state, "access_token", "/"))
        .add(build_expired_cookie(&state, "refresh_token", "/auth"));

    Ok((jar, Json(LogoutResponseBody { logged_out: true })))
}

// ---------------------------------------------------------------------------
// Handler: GET /auth/me
// ---------------------------------------------------------------------------

pub async fn me(ctx: AuthContext) -> Result<Json<MeResponse>, ApiError> {
    Ok(Json(ctx.me))
}

// ---------------------------------------------------------------------------
// Handler: GET /ready
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize)]
pub struct ReadyResponse {
    pub status: &'static str,
}

pub async fn ready(State(state): State<AppState>) -> Result<Json<ReadyResponse>, StatusCode> {
    sqlx::query("SELECT 1")
        .execute(&state.pool)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(Json(ReadyResponse { status: "ok" }))
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/register  (initiates OTP flow)
// ---------------------------------------------------------------------------

pub async fn register(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<InitiateRegistrationBody>,
) -> Result<(StatusCode, Json<OtpSentBody>), ApiError> {
    let email = email_input(&body.email, &body.password)?;
    let full = body.full_name.trim();
    let business = body.business_name.trim();
    for (field, value, max) in [("full_name", full, 100), ("business_name", business, 150)] {
        if !(2..=max).contains(&value.chars().count()) || value.chars().any(char::is_control) {
            return Err(crate::error::field(field, "Enter a valid name."));
        }
    }
    let auth_service = build_auth_service(&state);
    auth_service
        .initiate_registration(
            &email,
            &body.password,
            full,
            business,
            Some(addr.ip().to_string()),
        )
        .await
        .map_err(ApiError::from)?;

    Ok((
        StatusCode::ACCEPTED,
        Json(OtpSentBody { status: "otp_sent" }),
    ))
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/verify-registration
// ---------------------------------------------------------------------------

pub async fn verify_registration(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<VerifyRegistrationBody>,
) -> Result<Response, ApiError> {
    let email = Email::parse(&body.email)
        .map_err(|_| crate::error::field("email", "Enter a valid email address."))?;
    let full = body.full_name.trim();
    let business = body.business_name.trim();
    for (field, value, max) in [("full_name", full, 100), ("business_name", business, 150)] {
        if !(2..=max).contains(&value.chars().count()) || value.chars().any(char::is_control) {
            return Err(crate::error::field(field, "Enter a valid name."));
        }
    }
    if body.otp.len() != 6 || !body.otp.chars().all(|c| c.is_ascii_digit()) {
        return Err(crate::error::field(
            "otp",
            "Enter the 6-digit verification code.",
        ));
    }
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .complete_registration(&email, &body.otp, &body.password, full, business)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/resend-otp
// ---------------------------------------------------------------------------

pub async fn resend_otp(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<ResendOtpBody>,
) -> Result<(StatusCode, Json<OtpSentBody>), ApiError> {
    let email = Email::parse(&body.email)
        .map_err(|_| crate::error::field("email", "Enter a valid email address."))?;

    if !matches!(
        body.purpose.as_str(),
        "verify_registration" | "password_reset"
    ) {
        return Err(crate::error::field("purpose", "Invalid purpose."));
    }

    let auth_service = build_auth_service(&state);
    auth_service
        .resend_otp(&email, &body.purpose, Some(addr.ip().to_string()))
        .await
        .map_err(ApiError::from)?;

    Ok((
        StatusCode::ACCEPTED,
        Json(OtpSentBody { status: "otp_sent" }),
    ))
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/google
// ---------------------------------------------------------------------------

pub async fn google_sign_in(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<GoogleSignInBody>,
) -> Result<Response, ApiError> {
    if body.id_token.is_empty() {
        return Err(crate::error::field("id_token", "Google token is required."));
    }
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .google_sign_in(&body.id_token)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/google/complete
// ---------------------------------------------------------------------------

pub async fn google_complete(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<GoogleCompleteBody>,
) -> Result<Response, ApiError> {
    let business = body.business_name.trim();
    if !(2..=150).contains(&business.chars().count()) || business.chars().any(char::is_control) {
        return Err(crate::error::field(
            "business_name",
            "Enter a valid business name.",
        ));
    }
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .google_complete(&body.pending_token, business)
        .await
        .map_err(ApiError::from)?;
    login_result_to_response(&state, jar, result)
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/forgot-password
// ---------------------------------------------------------------------------

pub async fn forgot_password(
    State(state): State<AppState>,
    axum::extract::ConnectInfo(addr): axum::extract::ConnectInfo<std::net::SocketAddr>,
    Json(body): Json<ForgotPasswordBody>,
) -> Result<(StatusCode, Json<OtpSentBody>), ApiError> {
    // Always return 202 — prevents email enumeration
    if let Ok(email) = Email::parse(&body.email) {
        let auth_service = build_auth_service(&state);
        let _ = auth_service
            .forgot_password(&email, Some(addr.ip().to_string()))
            .await;
    }
    Ok((
        StatusCode::ACCEPTED,
        Json(OtpSentBody { status: "otp_sent" }),
    ))
}

// ---------------------------------------------------------------------------
// Handler: POST /auth/reset-password
// ---------------------------------------------------------------------------

pub async fn reset_password(
    State(state): State<AppState>,
    Json(body): Json<ResetPasswordBody>,
) -> Result<Json<PasswordResetBody>, ApiError> {
    let email = Email::parse(&body.email)
        .map_err(|_| crate::error::field("email", "Enter a valid email address."))?;
    if body.otp.len() != 6 || !body.otp.chars().all(|c| c.is_ascii_digit()) {
        return Err(crate::error::field(
            "otp",
            "Enter the 6-digit verification code.",
        ));
    }
    let auth_service = build_auth_service(&state);
    auth_service
        .reset_password(&email, &body.otp, &body.new_password)
        .await
        .map_err(ApiError::from)?;

    Ok(Json(PasswordResetBody {
        status: "password_reset",
    }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn email_input(raw: &str, password: &str) -> Result<Email, ApiError> {
    if password.is_empty() || password.chars().count() > 256 {
        return Err(crate::error::field(
            "password",
            "Enter a password of up to 256 characters.",
        ));
    }
    Email::parse(raw).map_err(|_| crate::error::field("email", "Enter a valid email address."))
}
