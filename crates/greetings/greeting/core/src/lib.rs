#![deny(missing_docs)]
//! Greetings: says hello to a caller by name.
//!
//! # Architecture
//!
//! - **domain** (this crate): models, ports and the service implementation
//! - **outbound**: where greeting templates come from
//! - **inbound**: Axum handlers

pub mod models;

pub mod ports;

pub mod service;

/// In-memory port implementations for tests in this family.
#[cfg(any(test, feature = "test-utils"))]
#[doc(hidden)]
pub mod fakes;
