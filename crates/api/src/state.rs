//! Shared application state passed to all Axum handlers.

use std::sync::Arc;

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
    pub settings: SessionSettings,
    pub limits: Arc<crate::guard::Limits>,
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
    // New services initialized from environment after construction
    pub otp_repo: Option<Arc<dyn app::auth::OtpRepository>>,
    pub email_sender: Option<Arc<dyn app::auth::EmailSender>>,
    pub google_verifier: Option<Arc<dyn app::auth::GoogleTokenVerifier>>,
}

impl AppState {
    pub fn new(pool: PgPool, jwt_service: JwtService) -> Self {
        Self {
            settings: SessionSettings::default(),
            limits: Default::default(),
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
            otp_repo: None,
            email_sender: None,
            google_verifier: None,
        }
    }
}

#[derive(Clone)]
pub struct SessionSettings {
    pub access: i64,
    pub inactivity: i64,
    pub absolute: i64,
    pub challenge: i64,
    pub secure: bool,
    pub origin: String,
}
impl Default for SessionSettings {
    fn default() -> Self {
        Self {
            access: 900,
            inactivity: 604800,
            absolute: 2592000,
            challenge: 300,
            secure: false,
            origin: "http://localhost:3000".into(),
        }
    }
}
impl SessionSettings {
    pub fn from_config(c: &crate::config::Config) -> Result<Self, &'static str> {
        let mut s = Self {
            origin: c.frontend_origin.clone(),
            secure: match c.app_env.as_str() {
                "production" | "staging" => true,
                "development" | "test" => false,
                _ => return Err("invalid APP_ENV"),
            },
            ..Self::default()
        };
        for (key, slot, max) in [
            ("ACCESS_TOKEN_TTL", &mut s.access, 3600),
            ("REFRESH_INACTIVITY_TTL", &mut s.inactivity, 7776000),
            ("SESSION_ABSOLUTE_TTL", &mut s.absolute, 31536000),
            ("SELECTION_CHALLENGE_TTL", &mut s.challenge, 900),
        ] {
            if let Ok(raw) = std::env::var(key) {
                *slot = raw
                    .parse::<i64>()
                    .ok()
                    .filter(|v| *v > 0 && *v <= max)
                    .ok_or(key)?;
            }
        }
        if s.access > s.inactivity || s.inactivity > s.absolute {
            return Err("invalid session lifetime ordering");
        }
        let origin = s
            .origin
            .parse::<axum::http::Uri>()
            .map_err(|_| "invalid FRONTEND_ORIGIN")?;
        if !matches!(origin.scheme_str(), Some("http" | "https"))
            || origin.host().is_none()
            || origin.query().is_some()
            || origin.path() != "/"
            || s.origin.ends_with('/')
            || s.origin.parse::<axum::http::HeaderValue>().is_err()
        {
            return Err("invalid FRONTEND_ORIGIN");
        }
        if s.secure && (c.jwt_secret.len() < 32 || origin.scheme_str() != Some("https")) {
            return Err("secure environment requires HTTPS origin and 32+ byte JWT secret");
        }
        Ok(s)
    }
}
