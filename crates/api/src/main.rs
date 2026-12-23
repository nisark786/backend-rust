use std::process::ExitCode;

use api::config::Config;
use api::router;
use api::state::AppState;
use infra::jwt::JwtService;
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
    let mut state = AppState::new(pool, jwt_service);
    state.settings = match api::state::SessionSettings::from_config(&config) {
        Ok(s) => s,
        Err(e) => {
            error!("Configuration: {e}");
            return ExitCode::FAILURE;
        }
    };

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
