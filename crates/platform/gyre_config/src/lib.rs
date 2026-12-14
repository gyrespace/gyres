#![deny(missing_docs)]
//! Service configuration read from environment variables.

use std::{env, net::SocketAddr, path::PathBuf};

/// Why the configuration could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// `HOST` and `PORT` do not form a socket address.
    #[error("HOST/PORT do not form a valid socket address: {0}")]
    InvalidAddr(String),
    /// A required variable is unset or empty.
    #[error("{0} must be set (see .env.example)")]
    Missing(&'static str),
}

/// Runtime configuration for a gyre service.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address to bind (`HOST`, `PORT`; default `0.0.0.0:3000`).
    pub addr: SocketAddr,
    /// Built web app to serve (`STATIC_DIR`; default `apps/web/dist`).
    pub static_dir: PathBuf,
    /// Origin the browser uses to reach gyre, without a trailing slash
    /// (`PUBLIC_URL`; default `http://localhost:<PORT>`). OAuth redirect
    /// URIs are built from it.
    pub public_url: String,
    /// PostgreSQL connection string (`DATABASE_URL`, required).
    pub database_url: String,
    /// Google OAuth client credentials.
    pub google: GoogleOAuthConfig,
}

/// Google OAuth client credentials (`GOOGLE_CLIENT_ID`,
/// `GOOGLE_CLIENT_SECRET`, both required).
#[derive(Clone)]
pub struct GoogleOAuthConfig {
    /// OAuth client ID.
    pub client_id: String,
    /// OAuth client secret.
    pub client_secret: String,
}

// Hand-written so the secret never reaches logs.
impl std::fmt::Debug for GoogleOAuthConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoogleOAuthConfig")
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .finish()
    }
}

impl Config {
    /// Reads the configuration from the environment, using defaults for
    /// optional values.
    pub fn from_env() -> Result<Self, ConfigError> {
        let host = env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_owned());
        let port = env::var("PORT").unwrap_or_else(|_| "3000".to_owned());

        let raw_addr = format!("{host}:{port}");
        let addr = raw_addr
            .parse()
            .map_err(|_| ConfigError::InvalidAddr(raw_addr))?;

        let static_dir = env::var("STATIC_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("apps/web/dist"));

        let public_url = env::var("PUBLIC_URL")
            .unwrap_or_else(|_| format!("http://localhost:{port}"))
            .trim_end_matches('/')
            .to_owned();

        Ok(Self {
            addr,
            static_dir,
            public_url,
            database_url: required("DATABASE_URL")?,
            google: GoogleOAuthConfig {
                client_id: required("GOOGLE_CLIENT_ID")?,
                client_secret: required("GOOGLE_CLIENT_SECRET")?,
            },
        })
    }
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(ConfigError::Missing(name)),
    }
}
