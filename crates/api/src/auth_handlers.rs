//! HTTP handlers for authentication endpoints.

use app::auth::{AuthService, RefreshTokenLookup, RefreshTokenService};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use domain::auth::{IdentifyBusinessRow, LoginResult, MeResponse};
use domain::rbac::PhoneNumber;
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
    pub phone_number: String,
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
pub struct RegisterBody {
    pub phone_number: String,
    pub password: String,
    pub full_name: String,
    pub business_name: String,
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

/// Serialises as `{ "type": "authenticated", ... }` or
/// `{ "type": "business_selection_required", ... }`.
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

// ---------------------------------------------------------------------------
// Handler: POST /auth/login
// ---------------------------------------------------------------------------

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    let phone = phone_input(&body.phone_number, &body.password)?;

    let auth_service = build_auth_service(&state);

    let result = auth_service
        .login(&phone, &body.password)
        .await
        .map_err(ApiError::from)?;

    match result {
        LoginResult::Authenticated {
            user_id,
            business_id,
            full_name,
            business_name,
            permissions,
            tokens,
        } => {
            let jar = jar
                .add(build_access_cookie(&state, &tokens.access_token))
                .add(build_refresh_cookie(&state, &tokens.refresh_token));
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
    }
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

    match result {
        LoginResult::Authenticated {
            user_id,
            business_id,
            full_name,
            business_name,
            permissions,
            tokens,
        } => {
            let jar = jar
                .add(build_access_cookie(&state, &tokens.access_token))
                .add(build_refresh_cookie(&state, &tokens.refresh_token));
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
        LoginResult::BusinessSelectionRequired { .. } => Err(app::error::AppError::Internal(
            "select_business returned unexpected BusinessSelectionRequired".into(),
        )
        .into()),
    }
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

    // switch_business always returns Authenticated; guard against accidental variant
    match result {
        LoginResult::Authenticated {
            user_id,
            business_id,
            full_name,
            business_name,
            permissions,
            tokens,
        } => {
            let jar = jar
                .add(build_access_cookie(&state, &tokens.access_token))
                .add(build_refresh_cookie(&state, &tokens.refresh_token));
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
        LoginResult::BusinessSelectionRequired { .. } => Err(app::error::AppError::Internal(
            "switch_business returned unexpected BusinessSelectionRequired".into(),
        )
        .into()),
    }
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

    let jar = jar
        .add(build_access_cookie(&state, &result.tokens.access_token))
        .add(build_refresh_cookie(&state, &result.tokens.refresh_token));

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
// Handler: POST /auth/register
// ---------------------------------------------------------------------------

pub async fn register(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<RegisterBody>,
) -> Result<Response, ApiError> {
    let phone = phone_input(&body.phone_number, &body.password)?;

    let full = body.full_name.trim();
    let business = body.business_name.trim();
    for (field, value, max) in [("full_name", full, 100), ("business_name", business, 150)] {
        if !(2..=max).contains(&value.chars().count()) || value.chars().any(char::is_control) {
            return Err(crate::error::field(field, "Enter a valid name."));
        }
    }
    let auth_service = build_auth_service(&state);
    let result = auth_service
        .register(&phone, &body.password, full, business)
        .await
        .map_err(ApiError::from)?;

    match result {
        LoginResult::Authenticated {
            user_id,
            business_id,
            full_name,
            business_name,
            permissions,
            tokens,
        } => {
            let jar = jar
                .add(build_access_cookie(&state, &tokens.access_token))
                .add(build_refresh_cookie(&state, &tokens.refresh_token));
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
        LoginResult::BusinessSelectionRequired { .. } => Err(app::error::AppError::Internal(
            "register returned unexpected BusinessSelectionRequired".into(),
        )
        .into()),
    }
}

fn phone_input(raw: &str, password: &str) -> Result<PhoneNumber, ApiError> {
    if password.is_empty() || password.chars().count() > 256 {
        return Err(crate::error::field(
            "password",
            "Enter a password of up to 256 characters.",
        ));
    }
    PhoneNumber::parse(raw)
        .ok()
        .filter(|p| {
            p.as_str().strip_prefix("+91").is_some_and(|digits| {
                digits.len() == 10 && matches!(digits.as_bytes()[0], b'6'..=b'9')
            })
        })
        .ok_or_else(|| crate::error::field("phone_number", "Enter a valid Indian mobile number."))
}
