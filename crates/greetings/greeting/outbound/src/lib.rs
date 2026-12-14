#![deny(missing_docs)]
//! Part of `greeting`: the outbound adapters behind the core's ports.
//!
//! Swap [`static_template_repo`] for a database-backed repo when templates
//! need to be stored.

pub mod static_template_repo;
