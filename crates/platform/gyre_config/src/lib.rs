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
    /// `PUBLIC_URL` is not HTTPS and not a local address.
    #[error(
        "PUBLIC_URL must start with https:// (http:// is allowed only for localhost, 127.0.0.1 and [::1]): {0}"
    )]
    InsecurePublicUrl(String),
    /// A yes/no setting has another value.
    #[error("{0} must be true or false, not {1:?}")]
    InvalidBool(&'static str, String),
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
    /// Whether users may connect Gmail (`GMAIL_ENABLED`, default false).
    /// Needs `ENCRYPTION_KEY` (gyre_crypto) and the Gmail redirect URI
    /// registered in Google Cloud.
    pub gmail_enabled: bool,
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
        check_public_url(&public_url)?;

        let gmail_enabled = flag("GMAIL_ENABLED", env::var("GMAIL_ENABLED").ok())?;

        Ok(Self {
            gmail_enabled,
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

/// Session cookies are `Secure` only over HTTPS, so anything but a local
/// address must be served over HTTPS.
fn check_public_url(public_url: &str) -> Result<(), ConfigError> {
    let insecure = || ConfigError::InsecurePublicUrl(public_url.to_owned());

    if public_url.starts_with("https://") {
        return Ok(());
    }
    let authority = public_url
        .strip_prefix("http://")
        .ok_or_else(insecure)?
        .split('/')
        .next()
        .unwrap_or_default();
    // Drop the port: `[::1]:3000` keeps `[::1]`, `localhost:3000` keeps `localhost`.
    let host = match authority.strip_prefix('[') {
        Some(rest) => rest.split(']').next().unwrap_or_default(),
        None => authority.split(':').next().unwrap_or_default(),
    };

    match host {
        "localhost" | "127.0.0.1" | "::1" => Ok(()),
        _ => Err(insecure()),
    }
}

/// A yes/no setting: unset or empty is false.
fn flag(name: &'static str, raw: Option<String>) -> Result<bool, ConfigError> {
    match raw
        .as_deref()
        .map(str::trim)
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        None | Some("" | "false" | "0" | "no") => Ok(false),
        Some("true" | "1" | "yes") => Ok(true),
        Some(_) => Err(ConfigError::InvalidBool(name, raw.unwrap_or_default())),
    }
}

fn required(name: &'static str) -> Result<String, ConfigError> {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => Ok(value),
        _ => Err(ConfigError::Missing(name)),
    }
}

#[cfg(test)]
mod tests {
    use super::check_public_url;

    #[test]
    fn https_is_always_allowed() {
        assert!(check_public_url("https://gyre.example.com").is_ok());
        assert!(check_public_url("https://203.0.113.7:8443").is_ok());
    }

    #[test]
    fn http_is_allowed_only_for_local_addresses() {
        for url in [
            "http://localhost",
            "http://localhost:3000",
            "http://127.0.0.1:5173",
            "http://[::1]:3000",
        ] {
            assert!(check_public_url(url).is_ok(), "{url} should be allowed");
        }
    }

    #[test]
    fn http_elsewhere_and_other_schemes_are_refused() {
        for url in [
            "http://gyre.example.com",
            "http://203.0.113.7:3000",
            "http://localhost.example.com",
            "http://localhost@evil.example",
            "ftp://localhost",
            "localhost:3000",
        ] {
            assert!(check_public_url(url).is_err(), "{url} should be refused");
        }
    }
}

#[cfg(test)]
mod flag_tests {
    use super::flag;

    #[test]
    fn flags_are_off_unless_turned_on() {
        for raw in [None, Some(""), Some("false"), Some("0"), Some(" NO ")] {
            assert!(!flag("X", raw.map(str::to_owned)).unwrap(), "{raw:?}");
        }
        for raw in ["true", "1", "Yes"] {
            assert!(flag("X", Some(raw.to_owned())).unwrap(), "{raw}");
        }
        assert!(flag("X", Some("maybe".into())).is_err());
    }
}
