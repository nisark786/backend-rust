//! Shared application state passed to all Axum handlers.

use infra::jwt::JwtService;
use infra::password::Argon2Hasher;
use infra::refresh_token::RefreshTokenServiceImpl;
use infra::repo::auth_event_repo::PgAuthEventLogger;
use infra::repo::me_repo::PgMeRepository;
use infra::repo::refresh_repo::PgRefreshTokenLookup;
use infra::repo::registration_repo::PgRegistrationPersistence;
use infra::repo::rotate_repo::PgRotateRefreshPersistence;
use infra::repo::selection_challenge_repo::PgSelectionChallengePersistence;
use infra::repo::session_repo::PgCreateSessionPersistence;
use infra::repo::switch_repo::PgSwitchBusinessRepository;
use infra::repo::user_repo::PgUserRepository;
use sqlx::PgPool;

#[derive(Clone)]
pub struct AppState {
    pub pool: PgPool,
    pub jwt_service: JwtService,
    pub user_repo: PgUserRepository,
    pub reg_persistence: PgRegistrationPersistence,
    pub session_persistence: PgCreateSessionPersistence,
    pub rotate_persistence: PgRotateRefreshPersistence,
    pub refresh_lookup: PgRefreshTokenLookup,
    pub auth_event_logger: PgAuthEventLogger,
    pub selection_challenge: PgSelectionChallengePersistence,
    pub switch_persistence: PgSwitchBusinessRepository,
    pub me_repo: PgMeRepository,
    pub password_hasher: Argon2Hasher,
    pub refresh_token_service: RefreshTokenServiceImpl,
}

impl AppState {
    pub fn new(pool: PgPool, jwt_service: JwtService) -> Self {
        Self {
            user_repo: PgUserRepository::new(pool.clone()),
            reg_persistence: PgRegistrationPersistence::new(pool.clone()),
            session_persistence: PgCreateSessionPersistence::new(pool.clone()),
            rotate_persistence: PgRotateRefreshPersistence::new(pool.clone()),
            refresh_lookup: PgRefreshTokenLookup::new(pool.clone()),
            auth_event_logger: PgAuthEventLogger::new(pool.clone()),
            selection_challenge: PgSelectionChallengePersistence::new(pool.clone()),
            switch_persistence: PgSwitchBusinessRepository::new(pool.clone()),
            me_repo: PgMeRepository::new(pool.clone()),
            password_hasher: Argon2Hasher,
            refresh_token_service: RefreshTokenServiceImpl,
            pool,
            jwt_service,
        }
    }
}
