use crate::state::AppState;
use axum::{
    Json,
    extract::{ConnectInfo, Request, State},
    http::{Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::Mutex,
    time::{Duration, Instant},
};
use tracing::Instrument;
use uuid::Uuid;

tokio::task_local! {static REQUEST_ID:Uuid;}
pub fn request_id() -> Uuid {
    REQUEST_ID
        .try_with(|v| *v)
        .unwrap_or_else(|_| Uuid::new_v4())
}

#[derive(Default)]
pub struct Limits(Mutex<HashMap<(IpAddr, bool), (Instant, u32)>>);
impl Limits {
    fn allow(&self, ip: IpAddr, credentials: bool) -> bool {
        let Ok(mut buckets) = self.0.lock() else {
            return false;
        };
        let minute = Duration::from_secs(60);
        let key = (ip, credentials);
        if buckets.len() >= 8192 && !buckets.contains_key(&key) {
            buckets.retain(|_, v| v.0.elapsed() < minute);
            if buckets.len() >= 8192 {
                return false;
            }
        }
        let item = buckets.entry(key).or_insert((Instant::now(), 0));
        if item.0.elapsed() >= minute {
            *item = (Instant::now(), 0)
        }
        item.1 = item.1.saturating_add(1);
        item.1 <= if credentials { 20 } else { 120 }
    }
}

fn problem(status: StatusCode, code: &str, message: &str) -> Response {
    (
        status,
        Json(
            serde_json::json!({"error":{"code":code,"message":message,"request_id":request_id()}}),
        ),
    )
        .into_response()
}

pub async fn protect(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let id = Uuid::new_v4();
    let path = req.uri().path().to_owned();
    if !path.starts_with("/auth/") {
        return next.run(req).await;
    }
    let mut response = REQUEST_ID
        .scope(
            id,
            async move {
                if req.method() == Method::POST {
                    if req
                        .headers()
                        .get(header::ORIGIN)
                        .and_then(|v| v.to_str().ok())
                        != Some(state.settings.origin.as_str())
                    {
                        return problem(
                            StatusCode::FORBIDDEN,
                            "ORIGIN_DENIED",
                            "Request origin rejected.",
                        );
                    }
                    if let Some(peer) = req.extensions().get::<ConnectInfo<SocketAddr>>()
                        && !state.limits.allow(
                            peer.0.ip(),
                            matches!(
                                path.as_str(),
                                "/auth/register" | "/auth/login" | "/auth/select-business"
                            ),
                        )
                    {
                        return problem(
                            StatusCode::TOO_MANY_REQUESTS,
                            "RATE_LIMITED",
                            "Too many requests. Try again in a minute.",
                        );
                    }
                }
                let res = next.run(req).await;
                let status = res.status();
                if status.is_client_error()
                    && !res
                        .headers()
                        .get(header::CONTENT_TYPE)
                        .is_some_and(|v| v == "application/json")
                {
                    return problem(
                        status,
                        "INVALID_REQUEST",
                        "Check the request body and content type.",
                    );
                }
                res
            }
            .instrument(tracing::info_span!("auth",request_id=%id)),
        )
        .await;
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        axum::http::HeaderValue::from_static("no-store"),
    );
    if let Ok(value) = id.to_string().parse() {
        response.headers_mut().insert("x-request-id", value);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_limits_do_not_block_logout_or_unrelated_peers() {
        let limits = Limits::default();
        let ip = IpAddr::from([127, 0, 0, 1]);
        for _ in 0..20 {
            assert!(limits.allow(ip, true));
        }
        assert!(!limits.allow(ip, true));
        assert!(limits.allow(ip, false));
        assert!(limits.allow(IpAddr::from([127, 0, 0, 2]), true));
    }
}
