//! Domain models for greetings.

use serde::{Deserialize, Serialize};

/// Longest accepted name, in characters.
pub const MAX_NAME_LENGTH: usize = 64;

/// Name used when the caller gives none.
pub const DEFAULT_NAME: &str = "world";

/// Errors returned by the greeting service.
#[derive(Debug, thiserror::Error)]
pub enum GreetingError {
    /// The template store failed.
    #[error("internal error")]
    Internal(Box<dyn std::error::Error + Send + Sync>),
}

/// Why a name was rejected.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum InvalidName {
    /// The name is empty once trimmed.
    #[error("name must not be empty")]
    Empty,
    /// The name is longer than [`MAX_NAME_LENGTH`].
    #[error("name must be at most {MAX_NAME_LENGTH} characters")]
    TooLong,
}

/// A caller's name: trimmed, non-empty, at most [`MAX_NAME_LENGTH`] characters.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Name(String);

impl Name {
    /// The name as a string slice.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Name {
    type Error = InvalidName;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let trimmed = value.trim();

        if trimmed.is_empty() {
            return Err(InvalidName::Empty);
        }
        if trimmed.chars().count() > MAX_NAME_LENGTH {
            return Err(InvalidName::TooLong);
        }

        Ok(Self(trimmed.to_owned()))
    }
}

impl From<Name> for String {
    fn from(value: Name) -> Self {
        value.0
    }
}

/// A greeting addressed to someone.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Greeting {
    /// The text to show.
    pub message: String,
}
