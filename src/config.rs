//! Configuration management for the MaxIOs3 server.
//! This file defines the `Config` struct and its methods for loading settings from environment variables.
//! It supports loading from a `.env` file and provides sensible defaults for all configuration options.

use crate::auth::context::Network;
use crate::MasterKey;
use anyhow::Context;
use std::env;
use std::fmt;

/// An access key and its secret. Deliberately not `Debug`.
#[derive(Clone)]
pub struct Credentials {
    pub access_key: String,
    pub secret_key: String,
}

impl Credentials {
    /// Random credentials, from the random numbers of the operating system.
    pub fn generate(prefix: &str) -> Self {
        let random = || uuid::Uuid::new_v4().simple().to_string();
        Self {
            access_key: format!("{prefix}{}", random()[..18].to_uppercase()),
            secret_key: random() + &random(),
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub storage_root: String,
    pub host: String,
    pub port: u16,
    pub log_level: String,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    /// The administrator's account, if it is configured.
    pub admin: Option<Credentials>,
    /// Encrypts the secret keys in the database.
    pub master_key: Option<MasterKey>,
    /// The master key used so far, while it is being replaced.
    pub master_key_previous: Option<MasterKey>,
    /// Reverse proxies whose word about the client is believed.
    pub trusted_proxies: Vec<Network>,
}

/// Goes to the log at startup, so it must not show any secret.
impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &without_password(&self.database_url))
            .field("storage_root", &self.storage_root)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("log_level", &self.log_level)
            .field("tls_cert", &self.tls_cert)
            .field("tls_key", &self.tls_key)
            .field("admin", &self.admin.as_ref().map(|a| &a.access_key))
            .field("master_key", &self.master_key.as_ref().map(|_| "***"))
            .field("trusted_proxies", &self.trusted_proxies)
            .finish()
    }
}

/// Hides the credentials and the parameters of a database URL, either of which
/// may contain a password.
fn without_password(url: &str) -> String {
    let (url, parameters) = match url.split_once('?') {
        Some((url, _)) => (url, "?***"),
        None => (url, ""),
    };
    match (url.split_once("://"), url.rsplit_once('@')) {
        (Some((scheme, _)), Some((_, host))) => format!("{scheme}://***@{host}{parameters}"),
        _ => format!("{url}{parameters}"),
    }
}

fn master_key(name: &str) -> anyhow::Result<Option<MasterKey>> {
    match env::var(name) {
        Ok(text) if !text.is_empty() => {
            Ok(Some(MasterKey::from_hex(&text).context(name.to_string())?))
        }
        _ => Ok(None),
    }
}

/// Reads a list such as `10.0.0.1, 192.168.0.0/16`.
fn networks(list: &str) -> anyhow::Result<Vec<Network>> {
    list.split(',')
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(|text| text.parse().map_err(anyhow::Error::msg))
        .collect()
}

/// Reads the administrator's account. Half of it is a mistake that must not
/// go unnoticed.
fn admin_from(
    access_key: Option<String>,
    secret_key: Option<String>,
) -> anyhow::Result<Option<Credentials>> {
    let set = |v: Option<String>| v.filter(|v| !v.is_empty());
    match (set(access_key), set(secret_key)) {
        (Some(access_key), Some(secret_key)) => Ok(Some(Credentials {
            access_key,
            secret_key,
        })),
        (None, None) => Ok(None),
        _ => anyhow::bail!("Set both ADMIN_ACCESS_KEY and ADMIN_SECRET_KEY, or neither"),
    }
}

impl Config {
    pub fn from_env() -> anyhow::Result<Self> {
        // Load .env file if it exists
        let _ = dotenvy::dotenv();

        Ok(Self {
            database_url: env::var("DATABASE_URL")
                .unwrap_or_else(|_| "sqlite:metadata.db".to_string()),
            storage_root: env::var("STORAGE_ROOT").unwrap_or_else(|_| "./data".to_string()),
            host: env::var("HOST").unwrap_or_else(|_| "0.0.0.0".to_string()),
            port: env::var("PORT")
                .ok()
                .and_then(|p| p.parse().ok())
                .unwrap_or(3000),
            log_level: env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_string()),
            tls_cert: env::var("TLS_CERT").ok(),
            tls_key: env::var("TLS_KEY").ok(),
            admin: admin_from(
                env::var("ADMIN_ACCESS_KEY").ok(),
                env::var("ADMIN_SECRET_KEY").ok(),
            )?,
            master_key: master_key("MASTER_KEY")?,
            master_key_previous: master_key("MASTER_KEY_PREVIOUS")?,
            trusted_proxies: networks(&env::var("TRUSTED_PROXIES").unwrap_or_default())
                .context("TRUSTED_PROXIES")?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_logged_configuration_shows_no_secret() {
        let config = Config {
            database_url: "postgres://me:p@ss@db.example/maxios3?password=hidden".into(),
            storage_root: "./data".into(),
            host: "0.0.0.0".into(),
            port: 3000,
            log_level: "info".into(),
            tls_cert: None,
            tls_key: None,
            admin: admin_from(Some("root".into()), Some("topsecret".into())).unwrap(),
            master_key: Some(MasterKey::from_hex(&"5e".repeat(32)).unwrap()),
            master_key_previous: None,
            trusted_proxies: Vec::new(),
        };
        let logged = format!("{config:?}");
        assert!(
            logged.contains("postgres://***@db.example/maxios3?***"),
            "{logged}"
        );
        assert!(logged.contains("root"));
        for secret in ["p@ss", "ss@", "hidden", "topsecret", "5e5e"] {
            assert!(!logged.contains(secret), "{logged}");
        }
        assert_eq!(
            without_password("sqlite:./metadata.db"),
            "sqlite:./metadata.db"
        );
    }

    #[test]
    fn trusted_proxies_are_a_list_of_networks() {
        assert!(networks("").unwrap().is_empty());
        assert_eq!(networks("10.0.0.1, ::1,192.168.0.0/16,").unwrap().len(), 3);
        assert!(networks("10.0.0.1 ::1").is_err() && networks("proxy.example").is_err());
    }

    #[test]
    fn admin_credentials_come_in_pairs() {
        let set = |v: &str| Some(v.to_string());
        assert!(admin_from(None, None).unwrap().is_none());
        assert!(admin_from(set(""), set("")).unwrap().is_none());
        assert!(admin_from(set("a"), None).is_err());
        assert!(admin_from(None, set("b")).is_err());
    }
}
