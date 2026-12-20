//! Shared application state passed to all Axum handlers.

use infra::jwt::JwtService;
use infra::password::Argon2Hasher;
use infra::refresh_token::RefreshTokenServiceImpl;
use infra::repo::audit_repo::PgAuditLogger;
use infra::repo::policy_repo::PgPolicyRepository;
use infra::repo::refresh_repo::PgRefreshTokenRepository;
use infra::repo::user_repo::PgUserRepository;
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt_service: JwtService,
    pub user_repo: PgUserRepository,
    pub policy_repo: PgPolicyRepository,
    pub refresh_repo: PgRefreshTokenRepository,
    pub audit_logger: PgAuditLogger,
    pub password_hasher: Argon2Hasher,
    pub refresh_token_service: RefreshTokenServiceImpl,
}

impl AppState {
    pub fn new(pool: PgPool, jwt_service: JwtService) -> Self {
        Self {
            user_repo: PgUserRepository::new(pool.clone()),
            policy_repo: PgPolicyRepository::new(pool.clone()),
            refresh_repo: PgRefreshTokenRepository::new(pool.clone()),
            audit_logger: PgAuditLogger::new(pool.clone()),
            password_hasher: Argon2Hasher,
            refresh_token_service: RefreshTokenServiceImpl,
            pool,
            jwt_service,
        }
    }
}
