#![deny(missing_docs)]
//! Outbound adapters for the Gmail domain.

/// Google's OAuth endpoints and Gmail's profile, over HTTPS.
pub mod google_gmail_client;
/// Connected mailboxes in PostgreSQL, encrypted.
pub mod pg_gmail_account_repo;
