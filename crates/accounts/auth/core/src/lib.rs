#![deny(missing_docs)]
//! Accounts and sessions: sign up and sign in with Google.
//!
//! # Architecture
//!
//! - **domain** (this crate): models, ports and the service implementation
//! - **outbound**: the Google OAuth client and PostgreSQL stores
//! - **inbound**: Axum handlers and cookies

pub mod models;

pub mod ports;

pub mod service;

/// In-memory port implementations for tests in this family.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod fakes;
