//! Encrypts the secret keys of the users before they reach the database.
//!
//! Signatures can only be checked with the secret itself, so a hash will not
//! do. With a master key from the configuration, a copy of the database alone
//! is worth nothing: AES-256-GCM, a random nonce for each value, and bound to
//! the access key, so that a value cannot be moved to another account.

use crate::{S3User, UserMetadataEngine};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM, NONCE_LEN};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, Utc};
use std::sync::Arc;

/// Marks an encrypted value and names its format.
const PREFIX: &str = "enc:v1:";

/// A key of 256 bits. Deliberately not `Debug`.
#[derive(Clone)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn from_hex(text: &str) -> Result<Self> {
        let mut key = [0; 32];
        // The error must not repeat the key.
        if hex::decode_to_slice(text.trim(), &mut key).is_err() {
            bail!("a master key is 64 hexadecimal digits, for example from: openssl rand -hex 32");
        }
        Ok(Self(key))
    }

    fn cipher(&self) -> Result<RandomizedNonceKey> {
        RandomizedNonceKey::new(&AES_256_GCM, &self.0).context("master key not accepted")
    }

    fn encrypt(&self, access_key: &str, secret: &str) -> Result<String> {
        let mut data = secret.as_bytes().to_vec();
        let nonce = self
            .cipher()?
            .seal_in_place_append_tag(Aad::from(access_key.as_bytes()), &mut data)
            .context("encryption failed")?;
        let value = [nonce.as_ref().as_slice(), &data].concat();
        Ok(format!("{PREFIX}{}", STANDARD.encode(value)))
    }

    /// Returns nothing if the value was encrypted with another key, belongs to
    /// another account or was changed.
    fn decrypt(&self, access_key: &str, stored: &str) -> Option<String> {
        let mut value = STANDARD.decode(stored.strip_prefix(PREFIX)?).ok()?;
        let (nonce, data) = value.split_at_mut_checked(NONCE_LEN)?;
        let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
        let secret = self
            .cipher()
            .ok()?
            .open_in_place(nonce, Aad::from(access_key.as_bytes()), data)
            .ok()?;
        String::from_utf8(secret.to_vec()).ok()
    }
}

/// The users in the database, with their secrets encrypted if there is a key.
pub struct EncryptedUsers {
    inner: Arc<dyn UserMetadataEngine>,
    key: Option<MasterKey>,
}

impl EncryptedUsers {
    /// Checks that all secrets can be read, and encrypts those that are not
    /// encrypted yet or only with the `previous` key.
    pub async fn open(
        inner: Arc<dyn UserMetadataEngine>,
        key: Option<MasterKey>,
        previous: Option<MasterKey>,
    ) -> Result<Self> {
        let users = Self { inner, key };
        let mut changed = 0;
        for user in users.inner.list_users().await? {
            let Err(e) = users.reveal(user.clone()) else {
                if users.key.is_some() && !user.secret_key.starts_with(PREFIX) {
                    users
                        .create_user(
                            &user.access_key,
                            &user.secret_key,
                            &user.user_id,
                            user.read_only,
                            user.expires_at,
                            None,
                        )
                        .await?;
                    changed += 1;
                }
                continue;
            };
            let secret = previous
                .as_ref()
                .filter(|_| users.key.is_some())
                .and_then(|key| key.decrypt(&user.access_key, &user.secret_key));
            let Some(secret) = secret else {
                return Err(e);
            };
            users
                .create_user(
                    &user.access_key,
                    &secret,
                    &user.user_id,
                    user.read_only,
                    user.expires_at,
                    None,
                )
                .await?;
            changed += 1;
        }
        if changed > 0 {
            tracing::info!(users = changed, "Encrypted secret keys with the master key");
        }
        if users.key.is_none() {
            tracing::warn!("MASTER_KEY is not set, secret keys are stored in plain text");
        }
        Ok(users)
    }

    fn reveal(&self, mut user: S3User) -> Result<S3User> {
        if user.secret_key.starts_with(PREFIX) {
            let Some(key) = &self.key else {
                bail!("The secret keys in the database are encrypted, but MASTER_KEY is not set");
            };
            user.secret_key = key
                .decrypt(&user.access_key, &user.secret_key)
                .with_context(|| {
                    format!(
                        "The secret key of {} cannot be decrypted with this MASTER_KEY",
                        user.access_key
                    )
                })?;
        }
        Ok(user)
    }
}

#[async_trait]
impl UserMetadataEngine for EncryptedUsers {
    async fn get_user(&self, access_key: &str) -> Result<Option<S3User>> {
        let user = self.inner.get_user(access_key).await?;
        user.map(|user| self.reveal(user)).transpose()
    }

    async fn create_user(
        &self,
        access_key: &str,
        secret_key: &str,
        user_id: &str,
        read_only: bool,
        expires_at: Option<DateTime<Utc>>,
        by: Option<&str>,
    ) -> Result<()> {
        let stored = match &self.key {
            Some(key) => key.encrypt(access_key, secret_key)?,
            // It would be taken for an encrypted one.
            None if secret_key.starts_with(PREFIX) => {
                bail!("a secret key must not start with {PREFIX}")
            }
            None => secret_key.to_string(),
        };
        self.inner
            .create_user(access_key, &stored, user_id, read_only, expires_at, by)
            .await
    }

    async fn list_users(&self) -> Result<Vec<S3User>> {
        let users = self.inner.list_users().await?;
        users.into_iter().map(|user| self.reveal(user)).collect()
    }

    async fn set_last_used(&self, access_key: &str, time: DateTime<Utc>) -> Result<()> {
        self.inner.set_last_used(access_key, time).await
    }

    async fn disable_keys_of(&self, user_id: &str) -> Result<Vec<String>> {
        self.inner.disable_keys_of(user_id).await
    }

    async fn delete_user(&self, access_key: &str) -> Result<bool> {
        self.inner.delete_user(access_key).await
    }

    async fn set_user_active(&self, access_key: &str, is_active: bool) -> Result<bool> {
        self.inner.set_user_active(access_key, is_active).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteMetadata;

    fn key(digit: &str) -> Option<MasterKey> {
        Some(MasterKey::from_hex(&digit.repeat(64)).unwrap())
    }

    async fn secret(users: &dyn UserMetadataEngine, access_key: &str) -> String {
        users
            .get_user(access_key)
            .await
            .unwrap()
            .unwrap()
            .secret_key
    }

    #[test]
    fn a_value_opens_only_with_its_key_and_account() {
        let a = key("a").unwrap();
        let stored = a.encrypt("alice", "secret").unwrap();
        assert_ne!(stored, a.encrypt("alice", "secret").unwrap());
        assert_eq!(a.decrypt("alice", &stored).as_deref(), Some("secret"));
        assert!(a.decrypt("bob", &stored).is_none());
        assert!(key("b").unwrap().decrypt("alice", &stored).is_none());
        assert!(a.decrypt("alice", "enc:v1:AAAA").is_none());
        assert!(MasterKey::from_hex("abc").is_err());
    }

    #[tokio::test]
    async fn existing_secrets_are_encrypted_and_accounts_stay_as_they_are() {
        let db = Arc::new(SqliteMetadata::new("sqlite::memory:").await.unwrap());
        let expiry = Some("2030-01-01T00:00:00Z".parse().unwrap());
        db.create_user("alice", "secret", "a", true, expiry, None)
            .await
            .unwrap();
        db.set_user_active("alice", false).await.unwrap();

        let users = EncryptedUsers::open(db.clone(), key("a"), None)
            .await
            .unwrap();
        users
            .create_user("bob", "other", "b", false, None, None)
            .await
            .unwrap();
        for (name, expected) in [("alice", "secret"), ("bob", "other")] {
            assert!(secret(&*db, name).await.starts_with(PREFIX));
            assert_eq!(secret(&users, name).await, expected);
        }
        let alice = users.get_user("alice").await.unwrap().unwrap();
        assert!(!alice.is_active && alice.read_only && alice.user_id == "a");
        assert_eq!(alice.expires_at, expiry);
        assert_eq!(users.list_users().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn the_master_key_can_be_changed_but_not_left_out() {
        let db = Arc::new(SqliteMetadata::new("sqlite::memory:").await.unwrap());
        let users = EncryptedUsers::open(db.clone(), key("a"), None)
            .await
            .unwrap();
        users
            .create_user("alice", "secret", "a", false, None, None)
            .await
            .unwrap();
        let before = secret(&*db, "alice").await;

        assert!(EncryptedUsers::open(db.clone(), None, None).await.is_err());
        assert!(EncryptedUsers::open(db.clone(), None, key("a"))
            .await
            .is_err());
        assert!(EncryptedUsers::open(db.clone(), key("b"), None)
            .await
            .is_err());
        assert_eq!(secret(&*db, "alice").await, before);

        EncryptedUsers::open(db.clone(), key("b"), key("a"))
            .await
            .unwrap();
        let users = EncryptedUsers::open(db.clone(), key("b"), None)
            .await
            .unwrap();
        assert_eq!(secret(&users, "alice").await, "secret");
    }

    #[tokio::test]
    async fn without_a_key_nothing_that_looks_encrypted_is_stored() {
        let db = Arc::new(SqliteMetadata::new("sqlite::memory:").await.unwrap());
        let users = EncryptedUsers::open(db, None, None).await.unwrap();
        users
            .create_user("alice", "secret", "a", false, None, None)
            .await
            .unwrap();
        assert_eq!(secret(&users, "alice").await, "secret");
        assert!(users
            .create_user("bob", "enc:v1:x", "b", false, None, None)
            .await
            .is_err());
    }
}
