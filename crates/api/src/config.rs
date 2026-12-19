use std::env;
use std::fmt;
use std::net::{IpAddr, SocketAddr};

/// Validated runtime configuration loaded from environment variables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub app_env: String,
    pub bind_addr: SocketAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    InvalidHost(String),
    InvalidPort(String),
    EmptyAppEnv,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHost(val) => write!(f, "invalid HOST value: {val}"),
            Self::InvalidPort(val) => write!(f, "invalid PORT value: {val}"),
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
        Self::from_values(app_env.as_deref(), host.as_deref(), port.as_deref())
    }

    /// Parses and validates raw configuration values (pure helper for unit tests).
    pub fn from_values(
        app_env: Option<&str>,
        host: Option<&str>,
        port: Option<&str>,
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

        Ok(Self {
            app_env: app_env.to_string(),
            bind_addr: SocketAddr::new(ip, port),
        })
    }
}
