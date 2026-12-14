//! In-memory port implementations for tests.

use crate::ports::GreetingTemplateRepo;

/// Error returned by [`FakeGreetingTemplateRepo::failing`].
#[derive(Debug, thiserror::Error)]
#[error("fake template store failure")]
pub struct FakeRepoError;

/// A template store that returns a fixed template, or always fails.
pub struct FakeGreetingTemplateRepo {
    template: Option<String>,
}

impl FakeGreetingTemplateRepo {
    /// A store that always returns `template`.
    pub fn new(template: &str) -> Self {
        Self {
            template: Some(template.to_owned()),
        }
    }

    /// A store whose every call fails.
    pub fn failing() -> Self {
        Self { template: None }
    }
}

impl GreetingTemplateRepo for FakeGreetingTemplateRepo {
    type Err = FakeRepoError;

    async fn template(&self) -> Result<String, Self::Err> {
        self.template.clone().ok_or(FakeRepoError)
    }
}
