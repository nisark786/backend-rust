//! HTTP handlers for authentication endpoints.

use app::auth::AuthService;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::SET_COOKIE;
use axum::response::{IntoResponse, Response};
use domain::auth::{IdentifyResponse, LoginRequest};
use domain::rbac::PhoneNumber;
use serde::{Deserialize, Serialize};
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
    impl app::auth::PolicyRepository + '_,
    impl app::auth::RefreshTokenRepository + '_,
    impl app::auth::AuditLogger + '_,
    impl app::auth::PasswordHasher + '_,
    impl app::auth::TokenService + '_,
    impl app::auth::RefreshTokenService + '_,
> {
    AuthService {
        users: state.user_repo.clone(),
        policies: state.policy_repo.clone(),
        refresh_repo: state.refresh_repo.clone(),
        audit: state.audit_logger.clone(),
        password_hasher: state.password_hasher.clone(),
        token_service: state.jwt_service.clone(),
        refresh_token_service: state.refresh_token_service.clone(),
        refresh_token_ttl: chrono::Duration::days(7),
    }
}

fn set_token_cookies(access_token: &str, refresh_token: &str, is_production: bool) -> Vec<String> {
    let secure = if is_production { "; Secure" } else { "" };

    vec![
        format!("access_token={access_token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=900{secure}"),
        format!(
            "refresh_token={refresh_token}; HttpOnly; SameSite=Lax; Path=/auth; Max-Age=604800{secure}"
        ),
    ]
}

fn clear_token_cookies(is_production: bool) -> Vec<String> {
    let secure = if is_production { "; Secure" } else { "" };

    vec![
        format!("access_token=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0{secure}"),
        format!("refresh_token=; HttpOnly; SameSite=Lax; Path=/auth; Max-Age=0{secure}"),
    ]
}

pub async fn login(
    State(state): State<AppState>,
    Json(body): Json<LoginBody>,
) -> Result<Response, ApiError> {
    let phone = PhoneNumber::parse(&body.phone_number)
        .map_err(|_| app::error::AppError::Auth(domain::auth::AuthError::InvalidCredentials))?;

    let auth_service = build_auth_service(&state);

    let result = auth_service
        .login(LoginRequest {
            phone_number: phone,
            password: body.password,
            business_id: body.business_id,
        })
        .await
        .map_err(ApiError::from)?;

    let is_production = std::env::var("APP_ENV")
        .map(|v| v == "production")
        .unwrap_or(false);

    let cookies = set_token_cookies(
        &result.tokens.access_token,
        &result.tokens.refresh_token,
        is_production,
    );

    let mut response = (
        StatusCode::OK,
        Json(LoginResponseBody {
            user_id: result.user_id,
            business_id: result.business_id,
            full_name: result.full_name,
            permissions: result.permissions,
        }),
    )
        .into_response();

    for cookie in cookies {
        response
            .headers_mut()
            .append(SET_COOKIE, cookie.parse().expect("valid cookie header"));
    }

    Ok(response)
}

pub async fn refresh(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let cookie_header = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let refresh_token = cookie_header
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix("refresh_token="))
        .ok_or(app::error::AppError::Auth(
            domain::auth::AuthError::InvalidCredentials,
        ))?;

    let auth_service = build_auth_service(&state);
    let result = auth_service
        .refresh(refresh_token)
        .await
        .map_err(ApiError::from)?;

    let is_production = std::env::var("APP_ENV")
        .map(|v| v == "production")
        .unwrap_or(false);

    let cookies = set_token_cookies(
        &result.tokens.access_token,
        &result.tokens.refresh_token,
        is_production,
    );

    let mut response = (
        StatusCode::OK,
        Json(RefreshResponseBody { refreshed: true }),
    )
        .into_response();

    for cookie in cookies {
        response
            .headers_mut()
            .append(SET_COOKIE, cookie.parse().expect("valid cookie header"));
    }

    Ok(response)
}

pub async fn logout(
    State(state): State<AppState>,
    headers: axum::http::HeaderMap,
) -> Result<Response, ApiError> {
    let cookie_header = headers
        .get(axum::http::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    if let Some(refresh_token) = cookie_header
        .split(';')
        .map(str::trim)
        .find_map(|c| c.strip_prefix("refresh_token="))
    {
        let auth_service = build_auth_service(&state);
        auth_service
            .logout(refresh_token)
            .await
            .map_err(ApiError::from)?;
    }

    let is_production = std::env::var("APP_ENV")
        .map(|v| v == "production")
        .unwrap_or(false);

    let cookies = clear_token_cookies(is_production);

    let mut response = (
        StatusCode::OK,
        Json(LogoutResponseBody { logged_out: true }),
    )
        .into_response();

    for cookie in cookies {
        response
            .headers_mut()
            .append(SET_COOKIE, cookie.parse().expect("valid cookie header"));
    }

    Ok(response)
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
