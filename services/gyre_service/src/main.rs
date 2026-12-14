//! gyre service: the composition root. Wires outbound adapters into domain
//! services, mounts their inbound routers under `/api`, and serves the
//! built web app (`apps/web`) for every other path.

use std::{path::Path, sync::Arc};

use axum::{Json, Router, http::StatusCode, routing::get};
use greeting_core::service::GreetingServiceImpl;
use greeting_outbound::static_template_repo::StaticGreetingTemplateRepo;
use gyre_config::Config;
use model_error_response::ErrorResponse;
use serde::Serialize;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    gyre_entrypoint::init_tracing();

    let config = Config::from_env()?;
    let app = app(&config.static_dir);

    gyre_entrypoint::serve(config.addr, app).await?;
    Ok(())
}

fn app(static_dir: &Path) -> Router {
    Router::new()
        .nest("/api", api())
        .fallback_service(web_app(static_dir))
        .layer(TraceLayer::new_for_http())
}

/// Every API route. Add a family's router here when it is created.
fn api() -> Router {
    let greeting_service = GreetingServiceImpl::new(StaticGreetingTemplateRepo::default());

    Router::new()
        .route("/health", get(health))
        .nest(
            "/greetings",
            greeting_inbound::axum_router::router(Arc::new(greeting_service)),
        )
        // Unknown API paths get a JSON 404 rather than the web app.
        .fallback(|| async {
            let body = ErrorResponse {
                message: "not found".into(),
            };
            (StatusCode::NOT_FOUND, Json(body))
        })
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
