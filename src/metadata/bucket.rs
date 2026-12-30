//! Bucket and object metadata definitions for the MaxIOs3 server.
//! This file defines the `BucketMetadataEngine` trait and associated data structures.
//! It includes definitions for bucket and object metadata, as well as
//! the structures required for S3-compatible bucket policies.

use anyhow::Result;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct S3BucketMetadata {
    pub name: String,
    /// Access key of the user that created the bucket.
    ///
    /// Optional because buckets created before ownership was recorded have no
    /// owner. Those are treated as owned by nobody, which under the policy
    /// rules means a policy, if one exists, must allow the access explicitly.
    pub owner: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct S3ObjectMetadata {
    pub bucket: String,
    pub key: String,
    pub size: u64,
    pub content_type: String,
    pub checksum: String,
    pub metadata: Option<String>,
    pub storage_class: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct BucketPolicy {
    #[serde(rename = "Id", default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(rename = "Version")]
    pub version: String,
    #[serde(rename = "Statement")]
    pub statements: Vec<PolicyStatement>,
}

/// Unknown elements are refused: a `NotAction` that is silently dropped would
/// change what the statement says.
#[derive(Debug, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatement {
    #[serde(rename = "Sid", skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(rename = "Effect")]
    pub effect: String, // "Allow" or "Deny"
    #[serde(rename = "Principal")]
    pub principal: serde_json::Value,
    #[serde(rename = "Action")]
    pub action: serde_json::Value, // Can be String or Vec<String>
    #[serde(rename = "Resource")]
    pub resource: serde_json::Value, // Can be String or Vec<String>
    #[serde(rename = "Condition", default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<crate::auth::condition::Conditions>,
}

#[async_trait]
pub trait BucketMetadataEngine: Send + Sync {
    /// Creates a bucket owned by `owner`, which is the caller's user id.
    async fn create_bucket(&self, name: &str, owner: &str) -> Result<()>;

    /// The id of the user who created the bucket, if it was recorded.
    async fn get_bucket_owner(&self, bucket: &str) -> Result<Option<String>>;
    /// Hands a bucket over to another user. Returns whether it exists.
    async fn set_bucket_owner(&self, bucket: &str, owner: &str) -> Result<bool>;
    async fn delete_bucket(&self, name: &str) -> Result<()>;
    async fn list_buckets(&self) -> Result<Vec<S3BucketMetadata>>;
    async fn bucket_exists(&self, name: &str) -> Result<bool>;
    async fn save_object(&self, meta: S3ObjectMetadata) -> Result<()>;
    async fn get_object(&self, bucket: &str, key: &str) -> Result<Option<S3ObjectMetadata>>;
    async fn list_objects(&self, bucket: &str) -> Result<Vec<S3ObjectMetadata>>;
    async fn delete_object(&self, bucket: &str, key: &str) -> Result<()>;

    // Bucket Policy methods
    async fn get_bucket_policy(&self, bucket: &str) -> Result<Option<BucketPolicy>>;
    async fn set_bucket_policy(&self, bucket: &str, policy: BucketPolicy) -> Result<()>;
    async fn delete_bucket_policy(&self, bucket: &str) -> Result<()>;

    // Bucket Lifecycle methods (stored as raw XML)
    async fn get_bucket_lifecycle(&self, bucket: &str) -> Result<Option<String>>;
    async fn set_bucket_lifecycle(&self, bucket: &str, lifecycle_xml: String) -> Result<()>;
    async fn delete_bucket_lifecycle(&self, bucket: &str) -> Result<()>;

    // Bucket Versioning methods (status: "Enabled", "Suspended", or None)
    async fn get_bucket_versioning(&self, bucket: &str) -> Result<Option<String>>;
    async fn set_bucket_versioning(&self, bucket: &str, status: &str) -> Result<()>;

    // Object Lock Configuration (stored as raw XML)
    async fn get_object_lock_config(&self, bucket: &str) -> Result<Option<String>>;
    async fn set_object_lock_config(&self, bucket: &str, config_xml: String) -> Result<()>;

    // Generic sub-resource config storage (encryption, tagging, cors, etc.)
    async fn get_bucket_config(&self, bucket: &str, config_type: &str) -> Result<Option<String>>;
    async fn set_bucket_config(&self, bucket: &str, config_type: &str, xml: String) -> Result<()>;
    async fn delete_bucket_config(&self, bucket: &str, config_type: &str) -> Result<()>;
}
