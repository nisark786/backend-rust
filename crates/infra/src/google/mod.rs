//! Google ID token verification via JWKS RS256.
//!
//! Fetches Google's public keys from the JWKS endpoint, caches them with the
//! TTL from the Cache-Control header, and verifies RS256 JWT signatures.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use app::auth::{BoxFuture, GoogleClaims, GoogleTokenVerifier};
use app::error::AppError;
use domain::auth::AuthError;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, jwk::JwkSet};
use serde::Deserialize;

const GOOGLE_JWKS_URL: &str = "https://www.googleapis.com/oauth2/v3/certs";

#[derive(Debug, Deserialize)]
struct GoogleIdTokenClaims {
    sub: String,
    email: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    given_name: Option<String>,
    iss: String,
}

struct JwksCache {
    jwks: JwkSet,
    fetched_at: Instant,
    ttl: Duration,
}

pub struct GoogleJwksVerifier {
    client: reqwest::Client,
    client_id: String,
    cache: Arc<Mutex<Option<JwksCache>>>,
}

impl GoogleJwksVerifier {
    pub fn new(client_id: String) -> Self {
        Self {
            client: reqwest::Client::new(),
            client_id,
            cache: Arc::new(Mutex::new(None)),
        }
    }

    async fn fetch_jwks(&self) -> Result<(JwkSet, Duration), AppError> {
        let response = self
            .client
            .get(GOOGLE_JWKS_URL)
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("JWKS fetch failed: {e}")))?;

        let ttl = parse_max_age(
            response
                .headers()
                .get("cache-control")
                .and_then(|v| v.to_str().ok())
                .unwrap_or(""),
        )
        .unwrap_or(Duration::from_secs(3600));

        let jwks: JwkSet = response
            .json()
            .await
            .map_err(|e| AppError::Internal(format!("JWKS parse failed: {e}")))?;

        Ok((jwks, ttl))
    }

    async fn get_jwks(&self) -> Result<JwkSet, AppError> {
        // Check cache validity under lock
        {
            let guard = self
                .cache
                .lock()
                .map_err(|_| AppError::Internal("JWKS cache lock poisoned".into()))?;
            if let Some(ref cached) = *guard
                && cached.fetched_at.elapsed() < cached.ttl
            {
                return Ok(cached.jwks.clone());
            }
        }

        // Re-fetch outside the lock (async)
        let (jwks, ttl) = self.fetch_jwks().await?;

        {
            let mut guard = self
                .cache
                .lock()
                .map_err(|_| AppError::Internal("JWKS cache lock poisoned".into()))?;
            *guard = Some(JwksCache {
                jwks: jwks.clone(),
                fetched_at: Instant::now(),
                ttl,
            });
        }

        Ok(jwks)
    }
}

impl GoogleTokenVerifier for GoogleJwksVerifier {
    fn verify<'a>(&'a self, id_token: &'a str) -> BoxFuture<'a, Result<GoogleClaims, AppError>> {
        Box::pin(async move {
            let header = jsonwebtoken::decode_header(id_token)
                .map_err(|_| AppError::Auth(AuthError::GoogleTokenInvalid))?;

            let kid = header
                .kid
                .ok_or(AppError::Auth(AuthError::GoogleTokenInvalid))?;

            let jwks = self.get_jwks().await?;

            let jwk = match jwks.find(&kid) {
                Some(k) => k,
                None => {
                    // Key not found — may have rotated; re-fetch once
                    let (fresh_jwks, ttl) = self.fetch_jwks().await?;
                    let mut guard = self
                        .cache
                        .lock()
                        .map_err(|_| AppError::Internal("JWKS cache lock poisoned".into()))?;
                    *guard = Some(JwksCache {
                        jwks: fresh_jwks.clone(),
                        fetched_at: Instant::now(),
                        ttl,
                    });
                    return Err(AppError::Auth(AuthError::GoogleTokenInvalid));
                }
            };

            let decoding_key = DecodingKey::from_jwk(jwk)
                .map_err(|_| AppError::Auth(AuthError::GoogleTokenInvalid))?;

            let mut validation = Validation::new(Algorithm::RS256);
            validation.set_audience(&[&self.client_id]);
            validation.leeway = 0;

            let data =
                jsonwebtoken::decode::<GoogleIdTokenClaims>(id_token, &decoding_key, &validation)
                    .map_err(|_| AppError::Auth(AuthError::GoogleTokenInvalid))?;

            let claims = data.claims;

            // Validate issuer
            if claims.iss != "accounts.google.com" && claims.iss != "https://accounts.google.com" {
                return Err(AppError::Auth(AuthError::GoogleTokenInvalid));
            }

            let full_name = claims
                .name
                .or(claims.given_name)
                .unwrap_or_else(|| claims.email.split('@').next().unwrap_or("User").to_string());

            Ok(GoogleClaims {
                google_id: claims.sub,
                email: claims.email,
                full_name,
            })
        })
    }
}

fn parse_max_age(cache_control: &str) -> Option<Duration> {
    for part in cache_control.split(',') {
        let part = part.trim();
        if let Some(val) = part.strip_prefix("max-age=")
            && let Ok(secs) = val.trim().parse::<u64>()
        {
            return Some(Duration::from_secs(secs));
        }
    }
    None
}
