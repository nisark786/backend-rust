//! Axum extractor that decodes the JWT access token from an httpOnly cookie.

use app::auth::TokenService;
use axum::extract::FromRequestParts;
use axum::http::StatusCode;
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use axum_extra::extract::CookieJar;
use domain::auth::AuthClaims;
use serde::Serialize;
use uuid::Uuid;

use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct AuthContext {
    pub user_id: Uuid,
    pub business_id: Uuid,
    pub membership_id: Uuid,
    pub auth_version: i32,
}

#[derive(Debug, Serialize)]
struct AuthErrorBody {
    error: String,
}

pub struct AuthRejection(String);

impl IntoResponse for AuthRejection {
    fn into_response(self) -> Response {
        (
            StatusCode::UNAUTHORIZED,
            axum::Json(AuthErrorBody { error: self.0 }),
        )
            .into_response()
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = AuthRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let jar = CookieJar::from_request_parts(parts, state)
            .await
            .map_err(|_| AuthRejection("missing cookies".to_string()))?;

        let access_token = jar
            .get("access_token")
            .ok_or_else(|| AuthRejection("missing access token".to_string()))?;

        let claims = state
            .jwt_service
            .decode_access_token(access_token.value())
            .map_err(|_| AuthRejection("invalid or expired token".to_string()))?;

        Ok(AuthContext {
            user_id: claims.sub,
            business_id: claims.business_id,
            membership_id: claims.membership_id,
            auth_version: claims.auth_version,
        })
    }
}

impl From<AuthClaims> for AuthContext {
    fn from(claims: AuthClaims) -> Self {
        Self {
            user_id: claims.sub,
            business_id: claims.business_id,
            membership_id: claims.membership_id,
            auth_version: claims.auth_version,
        }
    }
}
