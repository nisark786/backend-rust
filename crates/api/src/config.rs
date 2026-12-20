use std::env;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Validated runtime configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub app_env: String,
    pub bind_addr: SocketAddr,
    pub database_url: Option<String>,
    pub db_max_connections: u32,
    pub jwt_secret: String,
    pub cookie_domain: Option<String>,
    pub frontend_origin: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidHost(String),
    InvalidPort(String),
    InvalidDbMaxConnections(String),
    EmptyAppEnv,
    MissingJwtSecret,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost(val) => write!(f, "invalid HOST value: {val}"),
            Self::InvalidPort(val) => write!(f, "invalid PORT value: {val}"),
            Self::InvalidDbMaxConnections(val) => {
                write!(f, "invalid DB_MAX_CONNECTIONS value: {val}")
            }
            Self::EmptyAppEnv => write!(f, "APP_ENV must not be empty"),
            Self::MissingJwtSecret => write!(f, "JWT_SECRET is required"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Loads configuration from process environment variables with safe local defaults.
    pub fn from_env() -> Result<Self, ConfigError> {
        let app_env = env::var("APP_ENV").ok();
        let host = env::var("HOST").ok();
        let port = env::var("PORT").ok();
        let database_url = env::var("DATABASE_URL").ok();
        let db_max_connections = env::var("DB_MAX_CONNECTIONS").ok();
        let jwt_secret = env::var("JWT_SECRET").ok();
        let cookie_domain = env::var("COOKIE_DOMAIN").ok();
        let frontend_origin = env::var("FRONTEND_ORIGIN").ok();
        Self::from_all_values(
            app_env.as_deref(),
            host.as_deref(),
            port.as_deref(),
            database_url.as_deref(),
            db_max_connections.as_deref(),
            jwt_secret.as_deref(),
            cookie_domain.as_deref(),
            frontend_origin.as_deref(),
        )
    }

    /// Parses and validates raw configuration values without database or auth fields.
    pub fn from_values(
        app_env: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
    ) -> Result<Self, ConfigError> {
        Self::from_all_values(
            app_env,
            host,
            port,
            None,
            None,
            Some("test-secret-at-least-32-bytes-long!!"),
            None,
            None,
        )
    }

    /// Parses and validates all raw configuration values (pure helper for unit tests).
    #[allow(clippy::too_many_arguments)]
    pub fn from_all_values(
        app_env: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
        database_url: Option<&str>,
        db_max_connections: Option<&str>,
        jwt_secret: Option<&str>,
        cookie_domain: Option<&str>,
        frontend_origin: Option<&str>,
    ) -> Result<Self, ConfigError> {
        let app_env = app_env.unwrap_or("development").trim();
        if app_env.is_empty() {
            return Err(ConfigError::EmptyAppEnv);
        }

        let host_raw = host.unwrap_or("127.0.0.1").trim();
        let ip: IpAddr = host_raw
            .parse()
            .map_err(|_| ConfigError::InvalidHost(host_raw.to_string()))?;

        let port_raw = port.unwrap_or("8080").trim();
        let port: u16 = port_raw
            .parse()
            .map_err(|_| ConfigError::InvalidPort(port_raw.to_string()))?;

        let database_url = database_url
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let max_conn_raw = db_max_connections.unwrap_or("10").trim();
        let db_max_connections: u32 = max_conn_raw
            .parse()
            .ok()
            .filter(|&n| n > 0)
            .ok_or_else(|| ConfigError::InvalidDbMaxConnections(max_conn_raw.to_string()))?;

        let jwt_secret = jwt_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingJwtSecret)?
            .to_string();

        let cookie_domain = cookie_domain
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);

        let frontend_origin = frontend_origin
            .unwrap_or("http://localhost:3000")
            .trim()
            .to_string();

        Ok(Self {
            app_env: app_env.to_string(),
            bind_addr: SocketAddr::new(ip, port),
            database_url,
            db_max_connections,
            jwt_secret,
            cookie_domain,
            frontend_origin,
        })
    }
}
