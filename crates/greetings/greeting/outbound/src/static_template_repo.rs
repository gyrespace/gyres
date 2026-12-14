//! A template store holding one template in memory.

use std::convert::Infallible;

use greeting_core::ports::GreetingTemplateRepo;

/// Serves one fixed template, set at startup.
pub struct StaticGreetingTemplateRepo {
    template: String,
}

impl StaticGreetingTemplateRepo {
    /// A store that always returns `template`.
    pub fn new(template: impl Into<String>) -> Self {
        Self {
            template: template.into(),
        }
    }
}

impl Default for StaticGreetingTemplateRepo {
    fn default() -> Self {
        Self::new("Hello, {name}! Welcome to gyre.")
    }
}

impl GreetingTemplateRepo for StaticGreetingTemplateRepo {
    type Err = Infallible;

    async fn template(&self) -> Result<String, Self::Err> {
        Ok(self.template.clone())
    }
}
