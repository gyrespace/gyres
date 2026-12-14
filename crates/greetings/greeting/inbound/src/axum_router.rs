//! Axum router for the greeting endpoints.
//!
//! Nested under `/api/greetings` by `gyre_service`:
//! - `GET /?name=<name>`: a greeting for `name`, or for everyone

/// Greet a caller.
pub mod greet;
#[cfg(test)]
mod test;

use std::sync::Arc;

use axum::{Json, Router, http::StatusCode, response::IntoResponse, routing::get};
use greeting_core::{
    models::{GreetingError, InvalidName},
    ports::GreetingService,
};
use model_error_response::ErrorResponse;

/// HTTP response mapping for greeting errors.
#[derive(Debug, thiserror::Error)]
pub enum GreetingApiError {
    /// The request's name was rejected.
    #[error(transparent)]
    InvalidName(#[from] InvalidName),
    /// The use case failed.
    #[error(transparent)]
    Domain(#[from] GreetingError),
}

impl IntoResponse for GreetingApiError {
    fn into_response(self) -> axum::response::Response {
        let status_code = match &self {
            GreetingApiError::InvalidName(_) => StatusCode::BAD_REQUEST,
            GreetingApiError::Domain(GreetingError::Internal(_)) => {
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };

        if status_code.is_server_error() {
            tracing::error!(error = ?self, "internal server error");
        }

        let body = ErrorResponse {
            message: self.to_string().into(),
        };
        (status_code, Json(body)).into_response()
    }
}

/// Router state containing the greeting service.
pub struct GreetingRouterState<S> {
    /// The greeting service implementation.
    pub service: Arc<S>,
}

// Derived `Clone` would require `S: Clone`; only the `Arc` is cloned.
impl<S> Clone for GreetingRouterState<S> {
    fn clone(&self) -> Self {
        Self {
            service: Arc::clone(&self.service),
        }
    }
}

/// The greeting routes, with their state applied.
pub fn router<S: GreetingService>(service: Arc<S>) -> Router {
    Router::new()
        .route("/", get(greet::handler::<S>))
        .with_state(GreetingRouterState { service })
}
