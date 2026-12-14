//! Per-client rate limits for `/api/auth/*`.
//!
//! Two budgets per client:
//! - **sign-in** (`/google/start`, `/google/callback`): each callback calls
//!   Google twice and writes to the database, so 10 a minute.
//! - **session** (`/me`, `/logout`, anything else): `/me` runs on every page
//!   load, so bursts of 60, refilling at 2 a second.
//!
//! A client is its IP address, or its /64 block for IPv6, where one machine
//! easily holds many addresses. Behind a proxy every request comes from the
//! proxy, so the client's address is read from `X-Forwarded-For`, but only
//! when the request comes from a proxy listed in `TRUSTED_PROXIES`.
//! Anyone else could write any address there.

use std::{
    net::{IpAddr, Ipv6Addr, SocketAddr},
    num::NonZeroU32,
    sync::Arc,
    time::Duration,
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
};
use governor::{
    DefaultKeyedRateLimiter, Quota, RateLimiter,
    clock::{Clock, DefaultClock},
};
use gyre_config::IpNet;
use model_error_response::ErrorResponse;

const SIGN_IN_PER_MINUTE: NonZeroU32 = NonZeroU32::new(10).unwrap();
const SESSION_PER_SECOND: NonZeroU32 = NonZeroU32::new(2).unwrap();
const SESSION_BURST: NonZeroU32 = NonZeroU32::new(60).unwrap();

/// How often to forget clients whose budget is full again, so the limiter's
/// memory doesn't grow with every address ever seen.
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// The rate limiters and the proxies trusted to name the client.
#[derive(Clone)]
pub struct RateLimits {
    sign_in: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    session: Arc<DefaultKeyedRateLimiter<IpAddr>>,
    trusted_proxies: Arc<[IpNet]>,
}

impl RateLimits {
    /// The production limits.
    pub fn new(trusted_proxies: Vec<IpNet>) -> Self {
        Self::with_quotas(
            Quota::per_minute(SIGN_IN_PER_MINUTE),
            Quota::per_second(SESSION_PER_SECOND).allow_burst(SESSION_BURST),
            trusted_proxies,
        )
    }

    fn with_quotas(sign_in: Quota, session: Quota, trusted_proxies: Vec<IpNet>) -> Self {
        Self {
            sign_in: Arc::new(RateLimiter::keyed(sign_in)),
            session: Arc::new(RateLimiter::keyed(session)),
            trusted_proxies: trusted_proxies.into(),
        }
    }

    /// Forgets idle clients every minute, for as long as the service runs.
    pub fn spawn_cleanup(&self) {
        let limits = self.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(CLEANUP_INTERVAL);
            loop {
                interval.tick().await;
                for limiter in [&limits.sign_in, &limits.session] {
                    limiter.retain_recent();
                    limiter.shrink_to_fit();
                }
            }
        });
    }
}

/// Applies the limits to `auth`, the router nested at `/api/auth`.
pub fn limit_auth(auth: Router, limits: RateLimits) -> Router {
    auth.layer(middleware::from_fn_with_state(limits, enforce))
}

async fn enforce(
    State(limits): State<RateLimits>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    request: Request,
    next: Next,
) -> Response {
    let client = client_key(client_ip(
        peer.ip(),
        request.headers(),
        &limits.trusted_proxies,
    ));
    // Inside the nested router, the path no longer has the `/api/auth` prefix.
    let sign_in = request.uri().path().starts_with("/google/");
    let limiter = if sign_in {
        &limits.sign_in
    } else {
        &limits.session
    };

    match limiter.check_key(&client) {
        Ok(()) => next.run(request).await,
        Err(not_until) => {
            let wait = not_until.wait_time_from(DefaultClock::default().now());
            let retry_after = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
            tracing::debug!(%client, sign_in, retry_after, "rate limited");
            too_many_requests(sign_in, retry_after.max(1))
        }
    }
}

/// Sign-in endpoints are browser navigations: send the browser back to the
/// app with a message. API calls get a JSON 429.
fn too_many_requests(sign_in: bool, retry_after_secs: u64) -> Response {
    let mut response = if sign_in {
        Redirect::to("/?auth_error=rate_limited").into_response()
    } else {
        let body = ErrorResponse {
            message: "too many requests, try again shortly".into(),
        };
        (StatusCode::TOO_MANY_REQUESTS, Json(body)).into_response()
    };
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_after_secs));
    response
}

/// The client's address. Requests from a trusted proxy are traced back
/// through `X-Forwarded-For`, right to left, to the first address that is
/// not itself a trusted proxy. Proxies append to the right, so entries left
/// of that one were written by the client and are ignored.
fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: &IpAddr| trusted.iter().any(|net| net.contains(ip));
    let peer = peer.to_canonical();
    if !is_trusted(&peer) {
        return peer;
    }

    let forwarded: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .collect();

    let mut client = peer;
    for entry in forwarded.iter().rev() {
        match entry.trim().parse::<IpAddr>() {
            Ok(ip) => {
                client = ip.to_canonical();
                if !is_trusted(&client) {
                    break;
                }
            }
            // Unreadable: stop at the last hop we could trust.
            Err(_) => break,
        }
    }
    client
}

/// The rate-limit key: the IPv4 address, or the IPv6 /64 block.
fn client_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(v6) => {
            let block = u128::from(v6) & !((1u128 << 64) - 1);
            IpAddr::V6(Ipv6Addr::from(block))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, SocketAddr};

    use axum::{
        Router,
        body::Body,
        extract::connect_info::MockConnectInfo,
        http::{HeaderMap, Request, StatusCode, header},
        routing::get,
    };
    use governor::Quota;
    use gyre_config::IpNet;
    use tower::ServiceExt;

    use super::{RateLimits, client_ip, client_key, limit_auth};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    fn forwarded(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append("x-forwarded-for", value.parse().unwrap());
        }
        headers
    }

    /// `/api/auth` as production nests it, with tiny quotas, for one client.
    fn app(peer: &str, trusted: &[&str]) -> Router {
        let ok = || async { "ok" };
        let auth = Router::new()
            .route("/google/start", get(ok))
            .route("/me", get(ok));
        let limits = RateLimits::with_quotas(
            Quota::per_hour(2u32.try_into().unwrap()),
            Quota::per_hour(3u32.try_into().unwrap()),
            nets(trusted),
        );
        let peer: SocketAddr = format!("{peer}:4000").parse().unwrap();
        Router::new()
            .nest(
                "/api",
                Router::new().nest("/auth", limit_auth(auth, limits)),
            )
            .layer(MockConnectInfo(peer))
    }

    async fn get_status(app: &Router, path: &str, xff: Option<&str>) -> (StatusCode, HeaderMap) {
        let mut request = Request::get(path);
        if let Some(xff) = xff {
            request = request.header("x-forwarded-for", xff);
        }
        let response = app
            .clone()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        (response.status(), response.headers().clone())
    }

    #[tokio::test]
    async fn sign_in_is_limited_and_redirects_with_a_message() {
        let app = app("203.0.113.5", &[]);
        for _ in 0..2 {
            assert_eq!(
                get_status(&app, "/api/auth/google/start", None).await.0,
                StatusCode::OK
            );
        }
        let (status, headers) = get_status(&app, "/api/auth/google/start", None).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(headers[header::LOCATION], "/?auth_error=rate_limited");
        assert!(
            headers[header::RETRY_AFTER]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= 1
        );
    }

    #[tokio::test]
    async fn session_has_its_own_budget_and_answers_429() {
        let app = app("203.0.113.5", &[]);
        for _ in 0..2 {
            get_status(&app, "/api/auth/google/start", None).await;
        }
        // Sign-in is used up; /me still has its own 3.
        for _ in 0..3 {
            assert_eq!(
                get_status(&app, "/api/auth/me", None).await.0,
                StatusCode::OK
            );
        }
        let (status, headers) = get_status(&app, "/api/auth/me", None).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(headers.contains_key(header::RETRY_AFTER));
    }

    #[tokio::test]
    async fn untrusted_clients_cannot_dodge_the_limit_with_x_forwarded_for() {
        let app = app("203.0.113.5", &[]);
        for n in 0..3 {
            get_status(&app, "/api/auth/me", Some(&format!("198.51.100.{n}"))).await;
        }
        let (status, _) = get_status(&app, "/api/auth/me", Some("198.51.100.99")).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn behind_a_trusted_proxy_each_client_has_its_own_budget() {
        let app = app("10.0.0.2", &["10.0.0.0/8"]);
        for _ in 0..3 {
            get_status(&app, "/api/auth/me", Some("198.51.100.1")).await;
        }
        assert_eq!(
            get_status(&app, "/api/auth/me", Some("198.51.100.1"))
                .await
                .0,
            StatusCode::TOO_MANY_REQUESTS
        );
        assert_eq!(
            get_status(&app, "/api/auth/me", Some("198.51.100.2"))
                .await
                .0,
            StatusCode::OK
        );
    }

    #[test]
    fn client_ip_ignores_x_forwarded_for_from_untrusted_peers() {
        let headers = forwarded(&["198.51.100.1"]);
        assert_eq!(
            client_ip(ip("203.0.113.5"), &headers, &[]),
            ip("203.0.113.5")
        );
    }

    #[test]
    fn client_ip_takes_the_rightmost_untrusted_hop() {
        let trusted = nets(&["10.0.0.0/8"]);
        // The client forged the first entry; the proxy appended the real one.
        let headers = forwarded(&["1.1.1.1, 198.51.100.7, 10.0.0.9"]);
        assert_eq!(
            client_ip(ip("10.0.0.2"), &headers, &trusted),
            ip("198.51.100.7")
        );
        // Same across several header lines.
        let headers = forwarded(&["1.1.1.1", "198.51.100.7", "10.0.0.9"]);
        assert_eq!(
            client_ip(ip("10.0.0.2"), &headers, &trusted),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn client_ip_stops_at_unreadable_entries_and_handles_no_header() {
        let trusted = nets(&["10.0.0.0/8"]);
        let headers = forwarded(&["198.51.100.7, garbage, 10.0.0.9"]);
        assert_eq!(
            client_ip(ip("10.0.0.2"), &headers, &trusted),
            ip("10.0.0.9")
        );
        assert_eq!(
            client_ip(ip("10.0.0.2"), &HeaderMap::new(), &trusted),
            ip("10.0.0.2")
        );
    }

    #[test]
    fn ipv4_mapped_addresses_are_treated_as_ipv4() {
        let trusted = nets(&["10.0.0.0/8"]);
        let headers = forwarded(&["198.51.100.7"]);
        assert_eq!(
            client_ip(ip("::ffff:10.0.0.2"), &headers, &trusted),
            ip("198.51.100.7")
        );
    }

    #[test]
    fn ipv6_clients_share_a_budget_per_64_block() {
        assert_eq!(client_key(ip("2001:db8:1:2:aaaa::1")), ip("2001:db8:1:2::"));
        assert_eq!(
            client_key(ip("2001:db8:1:2:aaaa::1")),
            client_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        assert_ne!(
            client_key(ip("2001:db8:1:2::1")),
            client_key(ip("2001:db8:1:3::1"))
        );
        assert_eq!(client_key(ip("203.0.113.5")), ip("203.0.113.5"));
    }
}
