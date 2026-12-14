//! Handler for `GET /api/greetings`.

use axum::{
    Json,
    extract::{Query, State},
};
use greeting_core::{
    models::{Greeting, Name},
    ports::GreetingService,
};
use serde::Deserialize;

use super::{GreetingApiError, GreetingRouterState};

/// Query parameters for `GET /api/greetings`.
#[derive(Debug, Deserialize)]
pub struct GreetQuery {
    /// Who to greet; everyone when absent.
    pub name: Option<String>,
}

/// A greeting for `name`.
#[tracing::instrument(skip_all, err)]
pub async fn handler<S: GreetingService>(
    State(state): State<GreetingRouterState<S>>,
    Query(query): Query<GreetQuery>,
) -> Result<Json<Greeting>, GreetingApiError> {
    let name = query.name.map(Name::try_from).transpose()?;

    Ok(Json(state.service.greet(name).await?))
}
