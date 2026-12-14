#![deny(missing_docs)]
//! Service configuration read from environment variables.

use std::{env, net::SocketAddr, path::PathBuf};

/// Why the configuration could not be read.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// `HOST` and `PORT` do not form a socket address.
    #[error("HOST/PORT do not form a valid socket address: {0}")]
    InvalidAddr(String),
}

/// Runtime configuration for a gyre service.
#[derive(Debug, Clone)]
pub struct Config {
    /// Address to bind (`HOST`, `PORT`; default `0.0.0.0:3000`).
    pub addr: SocketAddr,
    /// Built web app to serve (`STATIC_DIR`; default `apps/web/dist`).
    pub static_dir: PathBuf,
}

impl Config {
    /// Reads the configuration from the environment, using defaults for unset values.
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

        Ok(Self { addr, static_dir })
    }
}
