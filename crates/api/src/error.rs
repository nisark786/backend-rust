//! Maps application errors to HTTP responses.

use app::error::AppError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use domain::auth::AuthError;
use serde::Serialize;

#[derive(Debug, Serialize)]
struct ErrorBody {
    error: String,
}

pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match &self.0 {
            AppError::Auth(auth_err) => match auth_err {
                AuthError::InvalidCredentials => (StatusCode::UNAUTHORIZED, "invalid credentials"),
                AuthError::InactiveUser | AuthError::InactiveMembership => {
                    (StatusCode::FORBIDDEN, "account is inactive")
                }
                AuthError::InactiveBusiness => (StatusCode::FORBIDDEN, "business is inactive"),
                AuthError::TokenExpired => (StatusCode::UNAUTHORIZED, "token has expired"),
                AuthError::TokenRevoked => (StatusCode::UNAUTHORIZED, "token has been revoked"),
                AuthError::TokenReused => (
                    StatusCode::UNAUTHORIZED,
                    "session compromised — please login again",
                ),
                AuthError::MembershipNotFound => {
                    (StatusCode::FORBIDDEN, "not a member of this business")
                }
                AuthError::PhoneAlreadyRegistered => {
                    (StatusCode::CONFLICT, "phone number is already registered")
                }
                AuthError::WeakPassword => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "password must be at least 8 characters",
                ),
            },
            AppError::Database(_) => {
                tracing::error!(error = %self.0, "database error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
            AppError::Internal(_) => {
                tracing::error!(error = %self.0, "internal error");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
            }
        };

        (
            status,
            Json(ErrorBody {
                error: message.to_string(),
            }),
        )
            .into_response()
    }
}
