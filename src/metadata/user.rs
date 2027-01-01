//! User metadata definitions for the MaxIOs3 server.
//! This file defines the `UserMetadataEngine` trait and the `S3User` data structure.
//! It provides the interface for retrieving and creating user accounts,
//! which are essential for SigV4 authentication and access control.

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct S3User {
    pub access_key: String,
    pub secret_key: String,
    pub user_id: String,
    pub is_active: bool,
    /// Restricts this key to reading, whatever the user may do otherwise.
    pub read_only: bool,
    /// From then on, the key is refused.
    pub expires_at: Option<DateTime<Utc>>,
    /// Only accurate to some minutes, see `LastUsed`.
    pub last_used_at: Option<DateTime<Utc>>,
    /// The access key that created this one. Nothing for the configuration.
    pub created_by: Option<String>,
    /// When the secret was last replaced, and with which access key.
    pub secret_changed_at: Option<DateTime<Utc>>,
    pub secret_changed_by: Option<String>,
    pub created_at: DateTime<Utc>,
}

impl S3User {
    /// Why this key cannot be used at all, if it cannot.
    pub fn refusal(&self, now: DateTime<Utc>) -> Option<&'static str> {
        if !self.is_active {
            return Some("User account is inactive");
        }
        match self.expires_at {
            Some(end) if end <= now => Some("This access key has expired"),
            _ => None,
        }
    }

    /// Whether this key can always make changes as an administrator.
    pub fn is_lasting_admin(&self) -> bool {
        self.user_id == "admin" && self.is_active && !self.read_only && self.expires_at.is_none()
    }
}

/// When keys were last used, as far as the database knows. Writing it on every
/// request would make each of them wait for the database.
#[derive(Default)]
pub struct LastUsed(std::sync::Mutex<std::collections::HashMap<String, DateTime<Utc>>>);

impl LastUsed {
    /// Notes the use of a key, and tells whether it is time to write it down.
    pub fn note(&self, access_key: &str, now: DateTime<Utc>) -> bool {
        let mut known = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(written) = known.get_mut(access_key) {
            let due = now - *written >= chrono::Duration::minutes(5);
            if due {
                *written = now;
            }
            return due;
        }
        known.insert(access_key.to_string(), now);
        true
    }
}

#[async_trait]
pub trait UserMetadataEngine: Send + Sync {
    async fn get_user(&self, access_key: &str) -> Result<Option<S3User>>;
    /// Creates or replaces an access key. Whether it is enabled stays as it is.
    /// Creates a key or replaces what is known about it. `by` is the access key
    /// that sets a new secret, if it is a new one.
    async fn create_user(
        &self,
        access_key: &str,
        secret_key: &str,
        user_id: &str,
        read_only: bool,
        expires_at: Option<DateTime<Utc>>,
        by: Option<&str>,
    ) -> Result<()>;
    /// Disables all keys of a user, and returns them.
    async fn disable_keys_of(&self, user_id: &str) -> Result<Vec<String>>;
    async fn set_last_used(&self, access_key: &str, time: DateTime<Utc>) -> Result<()>;
    async fn list_users(&self) -> Result<Vec<S3User>>;
    /// Returns whether the access key existed.
    async fn delete_user(&self, access_key: &str) -> Result<bool>;
    /// Returns whether the access key exists.
    async fn set_user_active(&self, access_key: &str, is_active: bool) -> Result<bool>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_works_until_it_expires() {
        let now = Utc::now();
        let mut key = S3User {
            access_key: "k".into(),
            secret_key: "s".into(),
            user_id: "admin".into(),
            is_active: true,
            read_only: false,
            expires_at: None,
            last_used_at: None,
            created_by: None,
            secret_changed_at: None,
            secret_changed_by: None,
            created_at: now,
        };
        assert!(key.refusal(now).is_none() && key.is_lasting_admin());
        key.expires_at = Some(now + chrono::Duration::seconds(1));
        assert!(key.refusal(now).is_none() && !key.is_lasting_admin());
        key.expires_at = Some(now);
        assert!(key.refusal(now).unwrap().contains("expired"));
        key.expires_at = None;
        key.is_active = false;
        assert!(key.refusal(now).unwrap().contains("inactive"));
    }

    #[test]
    fn the_use_of_a_key_is_written_down_now_and_then() {
        let (used, now) = (LastUsed::default(), Utc::now());
        let after = |minutes| now + chrono::Duration::minutes(minutes);
        assert!(used.note("a", now) && used.note("b", now));
        assert!(!used.note("a", after(4)) && used.note("a", after(5)));
        assert!(!used.note("a", after(9)) && used.note("b", after(9)));
    }
}
