//! gyre service: the composition root. Wires outbound adapters into domain
//! services, mounts their inbound routers under `/api`, and serves the
//! built web app (`apps/web`) for every other path.

use std::{path::Path, sync::Arc};

use auth_core::{
    models::{AuthError, SessionToken},
    ports::AuthService,
    service::{AuthServiceImpl, DEFAULT_SESSION_TTL},
};
use auth_outbound::{
    google_oauth_client::GoogleOAuthHttpClient, pg_session_repo::PgSessionRepo,
    pg_user_repo::PgUserRepo,
};
use axum::{
    Json, Router,
    http::{HeaderName, HeaderValue, StatusCode, header},
    routing::get,
};
use gmail_core::service::GmailServiceImpl;
use gmail_inbound::axum_router::SessionUsers;
use gmail_outbound::{
    google_gmail_client::GoogleGmailClient, pg_gmail_account_repo::PgGmailAccountRepo,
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
        .merge(web_app(&config.static_dir));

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
    let auth_service = Arc::new(AuthServiceImpl::new(
        google,
        PgUserRepo::new(pool.clone()),
        PgSessionRepo::new(pool.clone()),
        DEFAULT_SESSION_TTL,
    ));
    let secure_cookies = config.public_url.starts_with("https://");

    let mut router = Router::new();
    if config.gmail_enabled {
        // Only now: without Gmail, nothing is encrypted and no key is needed.
        let cipher = gyre_crypto::CryptoConfig::from_env()?.cipher();
        let gmail_google = GoogleGmailClient::new(
            config.google.client_id.clone(),
            config.google.client_secret.clone(),
            format!("{}/api/gmail/callback", config.public_url),
        )?;
        let gmail_service =
            GmailServiceImpl::new(gmail_google, PgGmailAccountRepo::new(pool, cipher));
        router = router.nest(
            "/gmail",
            gmail_inbound::axum_router::router(
                Arc::new(gmail_service),
                Arc::new(AuthSessions(Arc::clone(&auth_service))),
                secure_cookies,
            ),
        );
        tracing::info!("Gmail connect is on");
    }

    Ok(router
        .route("/health", get(health))
        .nest(
            "/greetings",
            greeting_inbound::axum_router::router(Arc::new(greeting_service)),
        )
        .nest(
            "/auth",
            auth_inbound::axum_router::router(
                auth_service,
                secure_cookies,
                config.gmail_enabled.then_some("/api/gmail/connect"),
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

/// Lets the Gmail routes find the signed-in user through the auth service.
struct AuthSessions<S>(Arc<S>);

impl<S: AuthService> SessionUsers for AuthSessions<S> {
    async fn user(
        &self,
        token: &str,
    ) -> Result<Option<gmail_core::models::GmailUser>, Box<dyn std::error::Error + Send + Sync>>
    {
        match self.0.current_user(&SessionToken(token.to_owned())).await {
            Ok(user) => Ok(Some(gmail_core::models::GmailUser {
                id: user.id.0,
                email: user.email,
            })),
            Err(AuthError::Unauthenticated) => Ok(None),
            Err(error) => Err(Box::new(error)),
        }
    }
}

/// The built SolidJS app. Unknown paths get `index.html` so client-side
/// routes load on refresh, except under `/assets`, where they get 404.
fn web_app(static_dir: &Path) -> Router {
    Router::new()
        // Build output with content-hashed names. A missing one is a real
        // 404: answering with index.html would hand the browser HTML as
        // script, and caches would keep it (nginx caches /assets for a year).
        .nest_service("/assets", ServeDir::new(static_dir.join("assets")))
        .fallback_service(
            ServeDir::new(static_dir).fallback(ServeFile::new(static_dir.join("index.html"))),
        )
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

    use super::{web_app, with_security_headers};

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

    /// A throwaway build directory: `index.html` and one asset.
    fn fake_build() -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "gyre-web-app-test-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(dir.join("assets")).unwrap();
        std::fs::write(dir.join("index.html"), "<!doctype html>app").unwrap();
        std::fs::write(dir.join("assets/index-abc123.js"), "console.log(1)").unwrap();
        dir
    }

    async fn fetch(router: &Router, path: &str) -> (u16, String, String) {
        let response = router
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status().as_u16();
        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            content_type,
            String::from_utf8_lossy(&body).into_owned(),
        )
    }

    #[tokio::test]
    async fn assets_are_served_and_missing_ones_are_404() {
        let dir = fake_build();
        let router = web_app(&dir);

        let (status, content_type, body) = fetch(&router, "/assets/index-abc123.js").await;
        assert_eq!(status, 200);
        assert!(content_type.contains("javascript"), "{content_type}");
        assert_eq!(body, "console.log(1)");

        let (status, _, body) = fetch(&router, "/assets/index-OLD.js").await;
        assert_eq!(status, 404);
        assert!(!body.contains("<!doctype html>"));

        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn other_paths_get_the_app_for_client_side_routes() {
        let dir = fake_build();
        let router = web_app(&dir);

        for path in ["/", "/settings", "/some/deep/route"] {
            let (status, content_type, body) = fetch(&router, path).await;
            assert_eq!(status, 200, "{path}");
            assert!(
                content_type.starts_with("text/html"),
                "{path}: {content_type}"
            );
            assert_eq!(body, "<!doctype html>app", "{path}");
        }

        std::fs::remove_dir_all(dir).unwrap();
    }
}
