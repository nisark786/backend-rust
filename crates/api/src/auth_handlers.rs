//! HTTP handlers for authentication endpoints.

use app::auth::AuthService;
use axum::Json;
use axum::extract::State;
use axum_extra::extract::CookieJar;
use axum_extra::extract::cookie::{Cookie, SameSite};
use domain::auth::IdentifyResponse;
use domain::rbac::PhoneNumber;
use serde::{Deserialize, Serialize};
use time::Duration;
use uuid::Uuid;

use crate::error::ApiError;
use crate::state::AppState;

#[derive(Debug, Deserialize)]
pub struct IdentifyBody {
    pub phone_number: String,
    pub password: String,
}

#[derive(Debug, Deserialize)]
pub struct LoginBody {
    pub phone_number: String,
    pub password: String,
    pub business_id: Uuid,
}

#[derive(Debug, Serialize)]
pub struct LoginResponseBody {
    pub user_id: Uuid,
    pub business_id: Uuid,
    pub full_name: String,
    pub permissions: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct RegisterBody {
    pub phone_number: String,
    pub password: String,
    pub full_name: String,
    pub business_name: String,
}

#[derive(Debug, Serialize)]
pub struct RefreshResponseBody {
    pub refreshed: bool,
}

#[derive(Debug, Serialize)]
pub struct LogoutResponseBody {
    pub logged_out: bool,
}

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
        refresh_token_ttl: chrono::Duration::days(7),
    }
}

fn is_production() -> bool {
    std::env::var("APP_ENV")
        .map(|v| v == "production")
        .unwrap_or(false)
}

fn build_access_cookie(token: &str) -> Cookie<'static> {
    let mut builder = Cookie::build(("access_token", token.to_string()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/")
        .max_age(Duration::minutes(15));
    if is_production() {
        builder = builder.secure(true);
    }
    builder.build()
}

fn build_refresh_cookie(token: &str) -> Cookie<'static> {
    let mut builder = Cookie::build(("refresh_token", token.to_string()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path("/auth")
        .max_age(Duration::days(7));
    if is_production() {
        builder = builder.secure(true);
    }
    builder.build()
}

fn build_expired_cookie(name: &str, path: &str) -> Cookie<'static> {
    let mut builder = Cookie::build((name.to_string(), String::new()))
        .http_only(true)
        .same_site(SameSite::Strict)
        .path(path.to_string())
        .max_age(Duration::ZERO);
    if is_production() {
        builder = builder.secure(true);
    }
    builder.build()
}

pub async fn login(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<LoginBody>,
) -> Result<(CookieJar, Json<LoginResponseBody>), ApiError> {
    let phone = PhoneNumber::parse(&body.phone_number)
        .map_err(|_| app::error::AppError::Auth(domain::auth::AuthError::InvalidCredentials))?;

    let auth_service = build_auth_service(&state);

    let result = auth_service
        .login(&phone, &body.password, body.business_id)
        .await
        .map_err(ApiError::from)?;

    let jar = jar
        .add(build_access_cookie(&result.tokens.access_token))
        .add(build_refresh_cookie(&result.tokens.refresh_token));

    Ok((
        jar,
        Json(LoginResponseBody {
            user_id: result.user_id,
            business_id: result.business_id,
            full_name: result.full_name,
            permissions: result.permissions,
        }),
    ))
}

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
        .add(build_access_cookie(&result.tokens.access_token))
        .add(build_refresh_cookie(&result.tokens.refresh_token));

    Ok((jar, Json(RefreshResponseBody { refreshed: true })))
}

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
        .add(build_expired_cookie("access_token", "/"))
        .add(build_expired_cookie("refresh_token", "/auth"));

    Ok((jar, Json(LogoutResponseBody { logged_out: true })))
}

pub async fn identify(
    State(state): State<AppState>,
    Json(body): Json<IdentifyBody>,
) -> Result<Json<IdentifyResponse>, ApiError> {
    let phone = PhoneNumber::parse(&body.phone_number)
        .map_err(|_| app::error::AppError::Auth(domain::auth::AuthError::InvalidCredentials))?;

    let auth_service = build_auth_service(&state);

    let result = auth_service
        .identify(&phone, &body.password)
        .await
        .map_err(ApiError::from)?;

    Ok(Json(result))
}

pub async fn register(
    State(state): State<AppState>,
    jar: CookieJar,
    Json(body): Json<RegisterBody>,
) -> Result<(CookieJar, Json<LoginResponseBody>), ApiError> {
    let phone = PhoneNumber::parse(&body.phone_number)
        .map_err(|_| app::error::AppError::Auth(domain::auth::AuthError::InvalidCredentials))?;

    let auth_service = build_auth_service(&state);

    let result = auth_service
        .register(&phone, &body.password, &body.full_name, &body.business_name)
        .await
        .map_err(ApiError::from)?;

    let jar = jar
        .add(build_access_cookie(&result.tokens.access_token))
        .add(build_refresh_cookie(&result.tokens.refresh_token));

    Ok((
        jar,
        Json(LoginResponseBody {
            user_id: result.user_id,
            business_id: result.business_id,
            full_name: result.full_name,
            permissions: result.permissions,
        }),
    ))
}
