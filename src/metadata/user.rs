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
    pub created_at: DateTime<Utc>,
}

#[async_trait]
pub trait UserMetadataEngine: Send + Sync {
    async fn get_user(&self, access_key: &str) -> Result<Option<S3User>>;
    /// Creates or replaces an access key. Whether it is enabled stays as it is.
    async fn create_user(
        &self,
        access_key: &str,
        secret_key: &str,
        user_id: &str,
        read_only: bool,
    ) -> Result<()>;
    async fn list_users(&self) -> Result<Vec<S3User>>;
    /// Returns whether the access key existed.
    async fn delete_user(&self, access_key: &str) -> Result<bool>;
    /// Returns whether the access key exists.
    async fn set_user_active(&self, access_key: &str, is_active: bool) -> Result<bool>;
}
