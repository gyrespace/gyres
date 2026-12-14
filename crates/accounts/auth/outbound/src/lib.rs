#![deny(missing_docs)]
//! Part of `auth`: the outbound adapters behind the core's ports: Google's
//! OAuth endpoints and the PostgreSQL user and session stores.

pub mod google_oauth_client;

pub mod pg_session_repo;

pub mod pg_user_repo;
