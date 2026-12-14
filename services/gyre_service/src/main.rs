//! gyre service: the composition root. Wires outbound adapters into domain
//! services, mounts their inbound routers under `/api`, and serves the
//! built web app (`apps/web`) for every other path.

mod rate_limit;

use std::{path::Path, sync::Arc};

use auth_core::service::{AuthServiceImpl, DEFAULT_SESSION_TTL};
use auth_outbound::{
    google_oauth_client::GoogleOAuthHttpClient, pg_session_repo::PgSessionRepo,
    pg_user_repo::PgUserRepo,
};
use axum::{
    Json, Router,
    http::{HeaderName, HeaderValue, StatusCode, header},
    routing::get,
};
use greeting_core::service::GreetingServiceImpl;
use greeting_outbound::static_template_repo::StaticGreetingTemplateRepo;
use gyre_config::Config;
use gyre_db::PgPool;
use model_error_response::ErrorResponse;
use serde::Serialize;
use tower_http::{
    services::{ServeDir, ServeFile},
    set_header::SetResponseHeaderLayer,
    trace::TraceLayer,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // A .env file is optional (Docker passes real environment variables),
    // but one that exists and cannot be read is an error.
    if let Err(error) = dotenvy::dotenv()
        && !error.not_found()
    {
        return Err(error.into());
    }

    gyre_entrypoint::init_tracing();

    let config = Config::from_env()?;

    let pool = gyre_db::connect(&config.database_url).await?;
    gyre_db::migrate(&pool).await?;

    let app = app(&config, pool)?;

    gyre_entrypoint::serve(config.addr, app).await?;
    Ok(())
}

fn app(config: &Config, pool: PgPool) -> Result<Router, Box<dyn std::error::Error>> {
    let https = config.public_url.starts_with("https://");
    let router = Router::new()
        .nest("/api", api(config, pool)?)
        .fallback_service(web_app(&config.static_dir));

    Ok(with_security_headers(router, https).layer(TraceLayer::new_for_http()))
}

/// What the page may load: only gyre itself, plus Google profile pictures.
/// No inline scripts, and no other site may frame the page.
const CONTENT_SECURITY_POLICY: &str = "default-src 'self'; \
     img-src 'self' https://*.googleusercontent.com; \
     object-src 'none'; base-uri 'self'; form-action 'self'; \
     frame-ancestors 'none'";

/// Adds the browser security headers to every response. HSTS only over
/// HTTPS: sent over plain HTTP it is ignored, and on localhost it would
/// break other local apps.
fn with_security_headers(router: Router, https: bool) -> Router {
    let mut headers = vec![
        (header::CONTENT_SECURITY_POLICY, CONTENT_SECURITY_POLICY),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::REFERRER_POLICY, "strict-origin-when-cross-origin"),
    ];
    if https {
        headers.push((header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"));
    }

    headers.into_iter().fold(
        router,
        |router, (name, value): (HeaderName, &'static str)| {
            router.layer(SetResponseHeaderLayer::if_not_present(
                name,
                HeaderValue::from_static(value),
            ))
        },
    )
}

/// Every API route. Add a family's router here when it is created.
fn api(config: &Config, pool: PgPool) -> Result<Router, Box<dyn std::error::Error>> {
    let greeting_service = GreetingServiceImpl::new(StaticGreetingTemplateRepo::default());

    let google = GoogleOAuthHttpClient::new(
        config.google.client_id.clone(),
        config.google.client_secret.clone(),
        format!("{}/api/auth/google/callback", config.public_url),
    )?;
    let auth_service = AuthServiceImpl::new(
        google,
        PgUserRepo::new(pool.clone()),
        PgSessionRepo::new(pool),
        DEFAULT_SESSION_TTL,
    );
    let secure_cookies = config.public_url.starts_with("https://");

    let rate_limits = rate_limit::RateLimits::new(config.trusted_proxies.clone());
    rate_limits.spawn_cleanup();

    Ok(Router::new()
        .route("/health", get(health))
        .nest(
            "/greetings",
            greeting_inbound::axum_router::router(Arc::new(greeting_service)),
        )
        .nest(
            "/auth",
            rate_limit::limit_auth(
                auth_inbound::axum_router::router(Arc::new(auth_service), secure_cookies),
                rate_limits,
            ),
        )
        // Unknown API paths get a JSON 404 rather than the web app.
        .fallback(|| async {
            let body = ErrorResponse {
                message: "not found".into(),
            };
            (StatusCode::NOT_FOUND, Json(body))
        }))
}

/// The built SolidJS app. Unknown paths get `index.html` so client-side
/// routes load on refresh.
fn web_app(static_dir: &Path) -> ServeDir<ServeFile> {
    ServeDir::new(static_dir).fallback(ServeFile::new(static_dir.join("index.html")))
}

#[derive(Serialize)]
struct Health {
    status: &'static str,
    version: &'static str,
}

async fn health() -> Json<Health> {
    Json(Health {
        status: "ok",
        version: env!("CARGO_PKG_VERSION"),
    })
}

#[cfg(test)]
mod tests {
    use axum::{
        Router,
        body::Body,
        http::{Request, header},
        routing::get,
    };
    use tower::ServiceExt;

    use super::with_security_headers;

    async fn headers_of(https: bool) -> axum::http::HeaderMap {
        let router = with_security_headers(Router::new().route("/", get(|| async { "ok" })), https);
        let response = router
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        response.headers().clone()
    }

    #[tokio::test]
    async fn every_response_gets_the_security_headers() {
        let headers = headers_of(false).await;

        let csp = headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
        assert!(csp.contains("default-src 'self'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("https://*.googleusercontent.com"));
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(
            headers[header::REFERRER_POLICY],
            "strict-origin-when-cross-origin"
        );
    }

    #[tokio::test]
    async fn hsts_is_sent_only_over_https() {
        assert!(
            !headers_of(false)
                .await
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
        assert_eq!(
            headers_of(true).await[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );
    }
}
