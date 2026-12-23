//! Maps application errors to HTTP responses with a unified error body format.

use std::collections::HashMap;

use app::error::AppError;
use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use domain::auth::AuthError;
use serde::Serialize;
use uuid::Uuid;

#[derive(Debug, Serialize)]
struct ApiErrorBody {
    error: ApiErrorDetail,
}

#[derive(Debug, Serialize)]
struct ApiErrorDetail {
    code: &'static str,
    message: String,
    request_id: Uuid,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<HashMap<String, Vec<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_seconds: Option<u64>,
}

pub struct ApiError(pub AppError);

impl From<AppError> for ApiError {
    fn from(e: AppError) -> Self {
        Self(e)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let retry_after = match &self.0 {
            AppError::Auth(AuthError::ResendTooSoon {
                retry_after_seconds,
            }) => Some(*retry_after_seconds),
            _ => None,
        };

        let (status, code, message) = match &self.0 {
            AppError::Auth(auth_err) => match auth_err {
                AuthError::Field(_, message) => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "VALIDATION_ERROR",
                    *message,
                ),
                AuthError::InvalidCredentials => (
                    StatusCode::UNAUTHORIZED,
                    "INVALID_CREDENTIALS",
                    "Invalid email or password.",
                ),
                AuthError::InactiveUser => (
                    StatusCode::FORBIDDEN,
                    "INACTIVE_USER",
                    "This account has been deactivated.",
                ),
                AuthError::InactiveMembership => (
                    StatusCode::FORBIDDEN,
                    "INACTIVE_MEMBERSHIP",
                    "Your membership in this business has been deactivated.",
                ),
                AuthError::InactiveBusiness => (
                    StatusCode::FORBIDDEN,
                    "INACTIVE_BUSINESS",
                    "This business has been deactivated.",
                ),
                AuthError::TokenExpired => (
                    StatusCode::UNAUTHORIZED,
                    "TOKEN_EXPIRED",
                    "Your session has expired. Please log in again.",
                ),
                AuthError::TokenRevoked => (
                    StatusCode::UNAUTHORIZED,
                    "TOKEN_REVOKED",
                    "Your session has been revoked.",
                ),
                AuthError::TokenReused => (
                    StatusCode::UNAUTHORIZED,
                    "TOKEN_REUSED",
                    "Session compromise detected. Please log in again.",
                ),
                AuthError::MembershipNotFound => (
                    StatusCode::FORBIDDEN,
                    "MEMBERSHIP_NOT_FOUND",
                    "No active membership found for this business.",
                ),
                AuthError::EmailAlreadyRegistered => (
                    StatusCode::CONFLICT,
                    "EMAIL_ALREADY_REGISTERED",
                    "An account with this email already exists.",
                ),
                AuthError::WeakPassword => (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "WEAK_PASSWORD",
                    "Password must be at least 8 characters.",
                ),
                AuthError::ChallengeInvalid => (
                    StatusCode::UNAUTHORIZED,
                    "CHALLENGE_INVALID",
                    "The selection challenge is invalid, expired, or already used.",
                ),
                AuthError::EmailNotVerified => (
                    StatusCode::FORBIDDEN,
                    "EMAIL_NOT_VERIFIED",
                    "Please verify your email address before signing in.",
                ),
                AuthError::OtpInvalid => (
                    StatusCode::BAD_REQUEST,
                    "OTP_INVALID",
                    "The verification code is incorrect or has expired.",
                ),
                AuthError::GoogleTokenInvalid => (
                    StatusCode::BAD_REQUEST,
                    "GOOGLE_TOKEN_INVALID",
                    "Google sign-in failed. Please try again.",
                ),
                AuthError::ResendTooSoon { .. } => (
                    StatusCode::TOO_MANY_REQUESTS,
                    "RESEND_TOO_SOON",
                    "A code was sent recently. Please wait before requesting another.",
                ),
                AuthError::PendingTokenInvalid => (
                    StatusCode::BAD_REQUEST,
                    "PENDING_TOKEN_INVALID",
                    "The pending sign-in token is invalid or has expired.",
                ),
            },
            AppError::Database(_) => {
                tracing::error!("database error");
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    "DATABASE_UNAVAILABLE",
                    "An unexpected error occurred.",
                )
            }
            AppError::Internal(_) => {
                tracing::error!("internal error");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "INTERNAL_ERROR",
                    "An unexpected error occurred.",
                )
            }
        };

        (
            status,
            Json(ApiErrorBody {
                error: ApiErrorDetail {
                    code,
                    message: message.to_string(),
                    request_id: crate::guard::request_id(),
                    retry_after_seconds: retry_after,
                    fields: match self.0 {
                        AppError::Auth(AuthError::Field(key, _)) => {
                            Some(HashMap::from([(key.into(), vec![message.into()])]))
                        }
                        AppError::Auth(AuthError::EmailAlreadyRegistered) => {
                            Some(HashMap::from([("email".into(), vec![message.into()])]))
                        }
                        AppError::Auth(AuthError::WeakPassword) => {
                            Some(HashMap::from([("password".into(), vec![message.into()])]))
                        }
                        _ => None,
                    },
                },
            }),
        )
            .into_response()
    }
}

pub fn field(key: &'static str, message: &'static str) -> ApiError {
    ApiError(AppError::Auth(AuthError::Field(key, message)))
}
