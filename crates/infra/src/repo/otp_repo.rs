//! OTP generation, storage, and verification via HMAC-SHA256.

use app::auth::OtpRepository;
use app::error::AppError;
use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use rand::RngExt;
use sha2::Sha256;
use sqlx::PgPool;
use subtle::ConstantTimeEq;
use uuid::Uuid;

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct PgOtpRepository {
    pool: PgPool,
    hmac_key: Vec<u8>,
}

impl PgOtpRepository {
    pub fn new(pool: PgPool, hmac_key: Vec<u8>) -> Self {
        Self { pool, hmac_key }
    }

    fn compute_hmac(&self, otp_code: &str) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key).expect("HMAC key length is valid");
        mac.update(otp_code.as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }
}

impl OtpRepository for PgOtpRepository {
    fn create_otp<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
        ip: Option<String>,
    ) -> app::auth::BoxFuture<'a, Result<String, AppError>> {
        Box::pin(async move {
            let code = {
                let n: u32 = rand::rng().random_range(0..1_000_000);
                format!("{n:06}")
            };
            let otp_hash = self.compute_hmac(&code);
            let expires_at = Utc::now() + Duration::minutes(10);
            let id = Uuid::new_v4();

            sqlx::query(
                "INSERT INTO email_otp_tokens (id, email, otp_hash, purpose, expires_at, ip_address)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(id)
            .bind(email)
            .bind(&otp_hash)
            .bind(purpose)
            .bind(expires_at)
            .bind(ip.as_deref())
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(code)
        })
    }

    fn verify_and_consume<'a>(
        &'a self,
        email: &'a str,
        otp_code: &'a str,
        purpose: &'a str,
    ) -> app::auth::BoxFuture<'a, Result<bool, AppError>> {
        Box::pin(async move {
            // Fetch the most recent active, unexpired, unlocked token
            let row = sqlx::query_as::<_, (Uuid, String, i32)>(
                "SELECT id, otp_hash, attempt_count
                 FROM email_otp_tokens
                 WHERE email = $1 AND purpose = $2
                   AND used_at IS NULL
                   AND expires_at > NOW()
                   AND attempt_count < 5
                 ORDER BY created_at DESC
                 LIMIT 1",
            )
            .bind(email)
            .bind(purpose)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            let Some((token_id, stored_hash, _)) = row else {
                return Ok(false);
            };

            let computed = self.compute_hmac(otp_code);
            let stored_bytes = hex::decode(&stored_hash)
                .map_err(|_| AppError::Internal("bad stored hash".into()))?;
            let computed_bytes = hex::decode(&computed)
                .map_err(|_| AppError::Internal("bad computed hash".into()))?;

            if bool::from(stored_bytes.as_slice().ct_eq(computed_bytes.as_slice())) {
                // Mark as used
                sqlx::query("UPDATE email_otp_tokens SET used_at = NOW() WHERE id = $1")
                    .bind(token_id)
                    .execute(&self.pool)
                    .await
                    .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(true)
            } else {
                // Increment attempt counter
                sqlx::query(
                    "UPDATE email_otp_tokens SET attempt_count = attempt_count + 1 WHERE id = $1",
                )
                .bind(token_id)
                .execute(&self.pool)
                .await
                .map_err(|e| AppError::Database(e.to_string()))?;
                Ok(false)
            }
        })
    }

    fn last_sent_at<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
    ) -> app::auth::BoxFuture<'a, Result<Option<DateTime<Utc>>, AppError>> {
        Box::pin(async move {
            let ts: Option<DateTime<Utc>> = sqlx::query_scalar(
                "SELECT MAX(created_at)
                 FROM email_otp_tokens
                 WHERE email = $1 AND purpose = $2 AND used_at IS NULL",
            )
            .bind(email)
            .bind(purpose)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(ts)
        })
    }

    fn invalidate_active<'a>(
        &'a self,
        email: &'a str,
        purpose: &'a str,
    ) -> app::auth::BoxFuture<'a, Result<(), AppError>> {
        Box::pin(async move {
            sqlx::query(
                "UPDATE email_otp_tokens
                 SET used_at = NOW()
                 WHERE email = $1 AND purpose = $2 AND used_at IS NULL",
            )
            .bind(email)
            .bind(purpose)
            .execute(&self.pool)
            .await
            .map_err(|e| AppError::Database(e.to_string()))?;

            Ok(())
        })
    }
}
