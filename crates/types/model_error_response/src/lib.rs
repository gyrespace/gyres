#![deny(missing_docs)]
//! The JSON body every HTTP error response carries.

use std::borrow::Cow;

use serde::{Deserialize, Serialize};

/// Error body returned by every inbound adapter.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorResponse {
    /// Human-readable description of what went wrong.
    pub message: Cow<'static, str>,
}
