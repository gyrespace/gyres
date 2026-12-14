//! Greeting service implementation.

#[cfg(test)]
mod test;

use crate::{
    models::{DEFAULT_NAME, Greeting, GreetingError, Name},
    ports::{GreetingService, GreetingTemplateRepo},
};

/// The concrete greeting service.
pub struct GreetingServiceImpl<R> {
    repo: R,
}

impl<R> GreetingServiceImpl<R> {
    /// Creates a service over the given template store.
    pub fn new(repo: R) -> Self {
        Self { repo }
    }
}

impl<R: GreetingTemplateRepo> GreetingService for GreetingServiceImpl<R> {
    #[tracing::instrument(skip_all, err)]
    async fn greet(&self, name: Option<Name>) -> Result<Greeting, GreetingError> {
        let template = self
            .repo
            .template()
            .await
            .map_err(|e| GreetingError::Internal(Box::new(e)))?;

        let name = name.as_ref().map_or(DEFAULT_NAME, Name::as_str);

        Ok(Greeting {
            message: template.replace("{name}", name),
        })
    }
}
