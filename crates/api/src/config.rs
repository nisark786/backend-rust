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
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidHost(String),
    InvalidPort(String),
    InvalidDbMaxConnections(String),
    EmptyAppEnv,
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
        Self::from_values_with_db(
            app_env.as_deref(),
            host.as_deref(),
            port.as_deref(),
            database_url.as_deref(),
            db_max_connections.as_deref(),
        )
    }

    /// Parses and validates raw configuration values without database fields.
    pub fn from_values(
        app_env: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
    ) -> Result<Self, ConfigError> {
        Self::from_values_with_db(app_env, host, port, None, None)
    }

    /// Parses and validates all raw configuration values (pure helper for unit tests).
    pub fn from_values_with_db(
        app_env: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
        database_url: Option<&str>,
        db_max_connections: Option<&str>,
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

        Ok(Self {
            app_env: app_env.to_string(),
            bind_addr: SocketAddr::new(ip, port),
            database_url,
            db_max_connections,
        })
    }
}
