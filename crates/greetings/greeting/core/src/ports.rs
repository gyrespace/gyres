//! Port definitions for the greeting domain.

use std::future::Future;

use crate::models::{Greeting, GreetingError, Name};

/// Where greeting templates come from. `{name}` in a template is replaced
/// with the caller's name.
pub trait GreetingTemplateRepo: Send + Sync + 'static {
    /// The error type returned by repository operations.
    type Err: std::error::Error + Send + Sync + 'static;

    /// The template to greet with.
    fn template(&self) -> impl Future<Output = Result<String, Self::Err>> + Send;
}

/// The greeting service.
pub trait GreetingService: Send + Sync + 'static {
    /// Greets `name`, or [`crate::models::DEFAULT_NAME`] when there is none.
    fn greet(
        &self,
        name: Option<Name>,
    ) -> impl Future<Output = Result<Greeting, GreetingError>> + Send;
}
