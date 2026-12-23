//! JWT access token and pending-token encoding/decoding (HMAC-SHA256).

use app::auth::TokenService;
use app::error::AppError;
use domain::auth::{AuthClaims, AuthError, GooglePendingClaims};
use jsonwebtoken::{DecodingKey, EncodingKey, Header, Validation, decode, encode};

#[derive(Clone)]
pub struct JwtService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl JwtService {
    pub fn new(secret: &[u8]) -> Self {
        Self {
            encoding_key: EncodingKey::from_secret(secret),
            decoding_key: DecodingKey::from_secret(secret),
        }
    }
}

impl TokenService for JwtService {
    fn issue_access_token(&self, claims: &AuthClaims) -> Result<String, AppError> {
        encode(&Header::default(), claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("JWT encode failed: {e}")))
    }

    fn decode_access_token(&self, token: &str) -> Result<AuthClaims, AppError> {
        let mut validation = Validation::default();
        validation.leeway = 0;
        validation.set_required_spec_claims(&["exp", "sub"]);

        let data = decode::<AuthClaims>(token, &self.decoding_key, &validation)
            .map_err(|_| AppError::Auth(AuthError::TokenExpired))?;
        Ok(data.claims)
    }

    fn issue_pending_token(&self, claims: &GooglePendingClaims) -> Result<String, AppError> {
        encode(&Header::default(), claims, &self.encoding_key)
            .map_err(|e| AppError::Internal(format!("pending JWT encode failed: {e}")))
    }

    fn decode_pending_token(&self, token: &str) -> Result<GooglePendingClaims, AppError> {
        let mut validation = Validation::default();
        validation.leeway = 0;
        validation.set_required_spec_claims(&["exp"]);

        let data = decode::<GooglePendingClaims>(token, &self.decoding_key, &validation)
            .map_err(|_| AppError::Auth(AuthError::PendingTokenInvalid))?;
        Ok(data.claims)
    }
}
