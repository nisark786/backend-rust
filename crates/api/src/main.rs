use std::env;
use std::process::ExitCode;
use std::sync::Arc;

use api::config::Config;
use api::router;
use api::state::AppState;
use infra::email::{LogEmailSender, SmtpEmailSender};
use infra::google::GoogleJwksVerifier;
use infra::jwt::JwtService;
use infra::repo::otp_repo::PgOtpRepository;
use tokio::net::TcpListener;
use tower_http::cors::CorsLayer;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    let _ = dotenvy::dotenv();
    init_tracing();

    let config = match Config::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            error!(error = %err, "failed to load configuration");
            return ExitCode::FAILURE;
        }
    };

    let pool = match config.database_url.as_deref() {
        Some(url) => match infra::db::connect_pool(url, config.db_max_connections).await {
            Ok(pool) => match infra::db::ping_db(&pool).await {
                Ok(()) => {
                    info!(
                        max_connections = config.db_max_connections,
                        "connected to PostgreSQL database"
                    );
                    pool
                }
                Err(err) => {
                    error!(error = %err, "PostgreSQL ping failed");
                    return ExitCode::FAILURE;
                }
            },
            Err(err) => {
                error!(error = %err, "failed to connect to PostgreSQL");
                return ExitCode::FAILURE;
            }
        },
        None => {
            error!("DATABASE_URL is required for authentication");
            return ExitCode::FAILURE;
        }
    };

    let jwt_service = JwtService::new(config.jwt_secret.as_bytes());
    let mut state = AppState::new(pool.clone(), jwt_service);
    state.settings = match api::state::SessionSettings::from_config(&config) {
        Ok(s) => s,
        Err(e) => {
            error!("Configuration: {e}");
            return ExitCode::FAILURE;
        }
    };

    // OTP repository — requires OTP_HMAC_KEY (hex-encoded 32+ bytes)
    let hmac_key = match env::var("OTP_HMAC_KEY") {
        Ok(raw) => match hex::decode(raw.trim()) {
            Ok(bytes) if bytes.len() >= 16 => bytes,
            Ok(_) => {
                error!("OTP_HMAC_KEY must be at least 16 bytes (32 hex chars)");
                return ExitCode::FAILURE;
            }
            Err(_) => {
                error!("OTP_HMAC_KEY must be valid hex");
                return ExitCode::FAILURE;
            }
        },
        Err(_) => {
            error!("OTP_HMAC_KEY is required");
            return ExitCode::FAILURE;
        }
    };
    state.otp_repo = Some(Arc::new(PgOtpRepository::new(pool.clone(), hmac_key)));

    // Email sender — EMAIL_MODE=log (default) or smtp
    let email_mode = env::var("EMAIL_MODE").unwrap_or_else(|_| "log".into());
    state.email_sender = match email_mode.trim() {
        "smtp" => {
            let username = env::var("SMTP_USERNAME").unwrap_or_default();
            let password = env::var("SMTP_PASSWORD").unwrap_or_default();
            let from =
                env::var("EMAIL_FROM").unwrap_or_else(|_| format!("TraceStack <{}>", username));
            match SmtpEmailSender::new(&username, &password, &from) {
                Ok(sender) => {
                    info!("email: using Gmail SMTP ({})", username);
                    Some(Arc::new(sender) as Arc<dyn app::auth::EmailSender>)
                }
                Err(e) => {
                    error!("SMTP setup failed: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        _ => {
            info!("email: using log sender (set EMAIL_MODE=smtp for real email)");
            Some(Arc::new(LogEmailSender) as Arc<dyn app::auth::EmailSender>)
        }
    };

    // Google verifier — GOOGLE_CLIENT_ID optional (signs in disabled if not set)
    let google_client_id = env::var("GOOGLE_CLIENT_ID").unwrap_or_default();
    if google_client_id.is_empty() {
        info!(
            "GOOGLE_CLIENT_ID not set — Google sign-in disabled (will return GoogleTokenInvalid)"
        );
    }
    state.google_verifier = Some(Arc::new(GoogleJwksVerifier::new(google_client_id))
        as Arc<dyn app::auth::GoogleTokenVerifier>);

    let cors = CorsLayer::new()
        .allow_origin(
            config
                .frontend_origin
                .parse::<axum::http::HeaderValue>()
                .expect("valid FRONTEND_ORIGIN"),
        )
        .allow_methods([
            axum::http::Method::GET,
            axum::http::Method::POST,
            axum::http::Method::PUT,
            axum::http::Method::PATCH,
            axum::http::Method::DELETE,
        ])
        .allow_headers([
            axum::http::header::CONTENT_TYPE,
            axum::http::header::AUTHORIZATION,
            axum::http::header::ACCEPT,
            axum::http::HeaderName::from_static("x-business-id"),
        ])
        .allow_credentials(true);

    let app = router(state).layer(cors);

    let listener = match TcpListener::bind(config.bind_addr).await {
        Ok(listener) => listener,
        Err(err) => {
            error!(addr = %config.bind_addr, error = %err, "failed to bind TCP listener");
            return ExitCode::FAILURE;
        }
    };

    info!(
        app_env = %config.app_env,
        addr = %config.bind_addr,
        "starting api server"
    );

    if let Err(err) = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await
    {
        error!(error = %err, "server error");
        return ExitCode::FAILURE;
    }

    info!("api server stopped cleanly");
    ExitCode::SUCCESS
}

fn init_tracing() {
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info,api=debug"));
    tracing_subscriber::fmt().with_env_filter(filter).init();
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to listen for Ctrl+C");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }

    info!("shutdown signal received, draining connections");
}
