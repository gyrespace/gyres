#![deny(missing_docs)]
//! Connecting a user's Gmail mailbox to gyres.
//!
//! The user grants `gmail.modify` on a consent screen of its own, separate
//! from signing in (which asks only for `openid email profile`). Gyres keeps
//! the refresh token, encrypted, to read the mailbox later; disconnecting
//! deletes it and revokes the grant at Google.
//!
//! # Architecture
//!
//! - **domain** (this crate): models, ports and the service implementation
//! - **outbound**: the Google client and the PostgreSQL store (which
//!   encrypts)
//! - **inbound**: Axum handlers and cookies

pub mod models;

pub mod ports;

pub mod service;

/// In-memory port implementations for tests in this family.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod fakes;
