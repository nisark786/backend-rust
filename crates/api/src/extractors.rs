//! The token identifies the row. PostgreSQL supplies live authorization.
use crate::{error::ApiError, state::AppState};
use app::auth::{MeRepository, TokenService};
use axum::{extract::FromRequestParts, http::request::Parts};
use axum_extra::extract::CookieJar;
use domain::auth::{AuthError, MeResponse};
use uuid::Uuid;

pub struct AuthContext {
    pub session_id: Uuid,
    pub me: MeResponse,
}

impl AuthContext {
    pub fn permits(&self, key: &str, location: Option<Uuid>) -> bool {
        self.me.permissions.iter().any(|p| p == key)
            && location.is_none_or(|id| {
                self.me.all_locations || self.me.allowed_location_ids.contains(&id.to_string())
            })
    }
}

impl FromRequestParts<AppState> for AuthContext {
    type Rejection = ApiError;
    async fn from_request_parts(parts: &mut Parts, state: &AppState) -> Result<Self, ApiError> {
        let jar = CookieJar::from_headers(&parts.headers);
        let token = jar
            .get("access_token")
            .ok_or(app::error::AppError::Auth(AuthError::TokenExpired))?;
        let c = state.jwt_service.decode_access_token(token.value())?;
        let me = state
            .me_repo
            .get_me(
                c.sub,
                c.business_id,
                c.membership_id,
                c.session_id,
                c.auth_version,
            )
            .await?;
        if let Some(expected) = parts.headers.get("x-business-id")
            && expected.as_bytes() != me.business_id.to_string().as_bytes()
        {
            return Err(ApiError(app::error::AppError::Auth(
                AuthError::MembershipNotFound,
            )));
        }
        Ok(Self {
            session_id: c.session_id,
            me,
        })
    }
}
