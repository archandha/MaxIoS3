//! SQLite implementation of the metadata engines for the MaxIOs3 server.
//! This file contains the `SqliteMetadata` struct, which implements the
//! `BucketMetadataEngine`, `MultipartMetadataEngine`, and `UserMetadataEngine` traits.
//! It handles all database operations, including table initialization and
//! CRUD operations for buckets, objects, policies, multipart uploads, and users.

use crate::metadata::bucket::{BucketMetadataEngine, S3BucketMetadata, S3ObjectMetadata};
use crate::metadata::multipart::{MultipartMetadataEngine, MultipartPart, MultipartUpload};
use crate::metadata::user::{S3User, UserMetadataEngine};
use anyhow::Result;
use async_trait::async_trait;
use sqlx::{sqlite::SqliteConnectOptions, Row, SqlitePool};
use std::str::FromStr;

pub struct SqliteMetadata {
    pool: SqlitePool,
}

impl SqliteMetadata {
    pub async fn new(database_url: &str) -> Result<Self> {
        let options = SqliteConnectOptions::from_str(database_url)?
            .create_if_missing(true)
            // Overwrites what is deleted or replaced, such as a secret key.
            .pragma("secure_delete", "ON");

        let pool = SqlitePool::connect_with(options).await?;

        // Create tables if they don't exist
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS buckets (
                name TEXT PRIMARY KEY,
                owner TEXT,
                owner_id TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS objects (
                bucket TEXT,
                key TEXT,
                size INTEGER,
                content_type TEXT,
                checksum TEXT,
                metadata TEXT,
                storage_class TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (bucket, key)
            )",
        )
        .execute(&pool)
        .await?;

        // Ensure columns exist (for existing databases)
        let _ = sqlx::query("ALTER TABLE buckets ADD COLUMN owner TEXT")
            .execute(&pool)
            .await;
        let _ = sqlx::query("ALTER TABLE buckets ADD COLUMN owner_id TEXT")
            .execute(&pool)
            .await;
        let _ = sqlx::query("ALTER TABLE objects ADD COLUMN metadata TEXT")
            .execute(&pool)
            .await;
        let _ = sqlx::query("ALTER TABLE objects ADD COLUMN storage_class TEXT")
            .execute(&pool)
            .await;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS multipart_uploads (
                upload_id TEXT PRIMARY KEY,
                bucket TEXT,
                key TEXT,
                metadata TEXT,
                content_type TEXT,
                storage_class TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        let _ = sqlx::query("ALTER TABLE multipart_uploads ADD COLUMN metadata TEXT")
            .execute(&pool)
            .await;
        let _ = sqlx::query("ALTER TABLE multipart_uploads ADD COLUMN content_type TEXT")
            .execute(&pool)
            .await;
        let _ = sqlx::query("ALTER TABLE multipart_uploads ADD COLUMN storage_class TEXT")
            .execute(&pool)
            .await;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS multipart_parts (
                upload_id TEXT,
                part_number INTEGER,
                size INTEGER,
                checksum TEXT,
                checksums TEXT,
                PRIMARY KEY (upload_id, part_number)
            )",
        )
        .execute(&pool)
        .await?;

        let _ = sqlx::query("ALTER TABLE multipart_parts ADD COLUMN checksums TEXT")
            .execute(&pool)
            .await;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS users (
                access_key TEXT PRIMARY KEY,
                secret_key TEXT,
                user_id TEXT,
                is_active BOOLEAN DEFAULT 1,
                read_only BOOLEAN NOT NULL DEFAULT 0,
                expires_at DATETIME,
                last_used_at DATETIME,
                created_by TEXT,
                secret_changed_at DATETIME,
                secret_changed_by TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        let _ = sqlx::query("ALTER TABLE users ADD COLUMN read_only BOOLEAN NOT NULL DEFAULT 0")
            .execute(&pool)
            .await;

        for column in [
            "expires_at DATETIME",
            "last_used_at DATETIME",
            "created_by TEXT",
            "secret_changed_at DATETIME",
            "secret_changed_by TEXT",
        ] {
            let sql = format!("ALTER TABLE users ADD COLUMN {column}");
            let _ = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&pool).await;
        }

        // Ownership used to be tied to the access key, and was lost with it. It
        // now belongs to the user, who may have several keys over time. Buckets
        // whose key is gone stay without an owner.
        sqlx::query(
            "UPDATE buckets SET owner_id =
                 (SELECT user_id FROM users WHERE users.access_key = buckets.owner)
             WHERE owner_id IS NULL AND owner IS NOT NULL",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_policies (
                bucket TEXT PRIMARY KEY,
                policy TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_lifecycle (
                bucket TEXT PRIMARY KEY,
                lifecycle TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_versioning (
                bucket TEXT PRIMARY KEY,
                status TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_object_lock (
                bucket TEXT PRIMARY KEY,
                config TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_configs (
                bucket TEXT NOT NULL,
                config_type TEXT NOT NULL,
                xml TEXT NOT NULL,
                PRIMARY KEY (bucket, config_type)
            )",
        )
        .execute(&pool)
        .await?;

        Self::create_access_tables(&pool).await?;

        Ok(Self { pool })
    }
}

#[async_trait]
impl BucketMetadataEngine for SqliteMetadata {
    async fn create_bucket(&self, name: &str, owner: &str) -> Result<()> {
        sqlx::query("INSERT OR IGNORE INTO buckets (name, owner_id) VALUES (?, ?)")
            .bind(name)
            .bind(owner)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_bucket(&self, name: &str) -> Result<()> {
        // The settings as well: whoever creates a bucket of that name next must
        // not inherit them.
        let mut tx = self.pool.begin().await?;
        for query in [
            "DELETE FROM buckets WHERE name = ?",
            "DELETE FROM objects WHERE bucket = ?",
            "DELETE FROM bucket_policies WHERE bucket = ?",
            "DELETE FROM bucket_lifecycle WHERE bucket = ?",
            "DELETE FROM bucket_versioning WHERE bucket = ?",
            "DELETE FROM bucket_object_lock WHERE bucket = ?",
            "DELETE FROM bucket_configs WHERE bucket = ?",
        ] {
            sqlx::query(query).bind(name).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn list_buckets(&self) -> Result<Vec<S3BucketMetadata>> {
        let rows = sqlx::query_as::<_, S3BucketMetadata>(
            "SELECT name, owner_id AS owner, created_at FROM buckets",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    async fn set_bucket_owner(&self, bucket: &str, owner: &str) -> Result<bool> {
        let done = sqlx::query("UPDATE buckets SET owner_id = ? WHERE name = ?")
            .bind(owner)
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    async fn get_bucket_owner(&self, bucket: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT owner_id FROM buckets WHERE name = ?")
            .bind(bucket)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.get::<Option<String>, _>("owner_id")))
    }

    async fn bucket_exists(&self, name: &str) -> Result<bool> {
        let row = sqlx::query("SELECT name FROM buckets WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    async fn save_object(&self, meta: S3ObjectMetadata) -> Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO objects (bucket, key, size, content_type, checksum, metadata, storage_class)
             VALUES (?, ?, ?, ?, ?, ?, ?)"
        )
        .bind(&meta.bucket)
        .bind(&meta.key)
        .bind(meta.size as i64)
        .bind(&meta.content_type)
        .bind(&meta.checksum)
        .bind(&meta.metadata)
        .bind(&meta.storage_class)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_object(&self, bucket: &str, key: &str) -> Result<Option<S3ObjectMetadata>> {
        let row = sqlx::query_as::<_, S3ObjectMetadata>(
            "SELECT bucket, key, size, content_type, checksum, metadata, storage_class, created_at FROM objects WHERE bucket = ? AND key = ?"
        )
        .bind(bucket)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    async fn list_objects(&self, bucket: &str) -> Result<Vec<S3ObjectMetadata>> {
        let rows = sqlx::query_as::<_, S3ObjectMetadata>(
            "SELECT bucket, key, size, content_type, checksum, metadata, storage_class, created_at FROM objects WHERE bucket = ?"
        )
        .bind(bucket)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM objects WHERE bucket = ? AND key = ?")
            .bind(bucket)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_policy(
        &self,
        bucket: &str,
    ) -> Result<Option<crate::metadata::bucket::BucketPolicy>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT policy FROM bucket_policies WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;

        if let Some((policy_json,)) = row {
            let policy = serde_json::from_str(&policy_json)?;
            Ok(Some(policy))
        } else {
            Ok(None)
        }
    }

    async fn set_bucket_policy(
        &self,
        bucket: &str,
        policy: crate::metadata::bucket::BucketPolicy,
    ) -> Result<()> {
        let policy_json = serde_json::to_string(&policy)?;
        sqlx::query("INSERT OR REPLACE INTO bucket_policies (bucket, policy) VALUES (?, ?)")
            .bind(bucket)
            .bind(policy_json)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_bucket_policy(&self, bucket: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_policies WHERE bucket = ?")
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_lifecycle(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT lifecycle FROM bucket_lifecycle WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(xml,)| xml))
    }

    async fn set_bucket_lifecycle(&self, bucket: &str, lifecycle_xml: String) -> Result<()> {
        sqlx::query("INSERT OR REPLACE INTO bucket_lifecycle (bucket, lifecycle) VALUES (?, ?)")
            .bind(bucket)
            .bind(lifecycle_xml)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn delete_bucket_lifecycle(&self, bucket: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_lifecycle WHERE bucket = ?")
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_versioning(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT status FROM bucket_versioning WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(s,)| s))
    }

    async fn set_bucket_versioning(&self, bucket: &str, status: &str) -> Result<()> {
        sqlx::query("INSERT OR REPLACE INTO bucket_versioning (bucket, status) VALUES (?, ?)")
            .bind(bucket)
            .bind(status)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_object_lock_config(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT config FROM bucket_object_lock WHERE bucket = ?")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(c,)| c))
    }

    async fn set_object_lock_config(&self, bucket: &str, config_xml: String) -> Result<()> {
        sqlx::query("INSERT OR REPLACE INTO bucket_object_lock (bucket, config) VALUES (?, ?)")
            .bind(bucket)
            .bind(config_xml)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_config(&self, bucket: &str, config_type: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT xml FROM bucket_configs WHERE bucket = ? AND config_type = ?")
                .bind(bucket)
                .bind(config_type)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(x,)| x))
    }

    async fn set_bucket_config(&self, bucket: &str, config_type: &str, xml: String) -> Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO bucket_configs (bucket, config_type, xml) VALUES (?, ?, ?)",
        )
        .bind(bucket)
        .bind(config_type)
        .bind(xml)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_bucket_config(&self, bucket: &str, config_type: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_configs WHERE bucket = ? AND config_type = ?")
            .bind(bucket)
            .bind(config_type)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl MultipartMetadataEngine for SqliteMetadata {
    async fn initiate_multipart(
        &self,
        bucket: &str,
        key: &str,
        metadata: Option<String>,
        content_type: Option<String>,
        storage_class: Option<String>,
    ) -> Result<String> {
        let upload_id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO multipart_uploads (upload_id, bucket, key, metadata, content_type, storage_class) VALUES (?, ?, ?, ?, ?, ?)"
        )
        .bind(&upload_id)
        .bind(bucket)
        .bind(key)
        .bind(&metadata)
        .bind(&content_type)
        .bind(&storage_class)
        .execute(&self.pool)
        .await?;
        Ok(upload_id)
    }

    async fn save_part(&self, upload_id: &str, part: MultipartPart) -> Result<()> {
        sqlx::query(
            "INSERT OR REPLACE INTO multipart_parts (upload_id, part_number, size, checksum, checksums)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(upload_id)
        .bind(part.part_number as i64)
        .bind(part.size as i64)
        .bind(&part.checksum)
        .bind(&part.checksums)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_multipart(&self, upload_id: &str) -> Result<Option<MultipartUpload>> {
        let upload_row = sqlx::query(
            "SELECT upload_id, bucket, key, metadata, content_type, storage_class FROM multipart_uploads WHERE upload_id = ?"
        )
        .bind(upload_id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = upload_row {
            let parts = sqlx::query_as::<_, MultipartPart>(
                "SELECT part_number, checksum, size, checksums FROM multipart_parts WHERE upload_id = ?",
            )
            .bind(upload_id)
            .fetch_all(&self.pool)
            .await?;

            Ok(Some(MultipartUpload {
                upload_id: row.get("upload_id"),
                bucket: row.get("bucket"),
                key: row.get("key"),
                parts,
                metadata: row.get("metadata"),
                content_type: row.get("content_type"),
                storage_class: row.get("storage_class"),
            }))
        } else {
            Ok(None)
        }
    }

    async fn complete_multipart(&self, upload_id: &str) -> Result<()> {
        sqlx::query("DELETE FROM multipart_parts WHERE upload_id = ?")
            .bind(upload_id)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM multipart_uploads WHERE upload_id = ?")
            .bind(upload_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn list_multipart_uploads(
        &self,
        bucket: &str,
        prefix: &str,
    ) -> Result<Vec<crate::metadata::multipart::MultipartUploadSummary>> {
        // Not LIKE, which ignores case and takes _ and % in the prefix for
        // wildcards.
        let rows = sqlx::query(
            "SELECT upload_id, bucket, key, storage_class, created_at FROM multipart_uploads
             WHERE bucket = ?1 AND substr(key, 1, length(?2)) = ?2",
        )
        .bind(bucket)
        .bind(prefix)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows
            .into_iter()
            .map(|r| crate::metadata::multipart::MultipartUploadSummary {
                upload_id: r.get("upload_id"),
                bucket: r.get("bucket"),
                key: r.get("key"),
                storage_class: r.get("storage_class"),
                initiated: r.get("created_at"),
            })
            .collect())
    }

    async fn find_stale_multipart_uploads(&self, older_than_seconds: u64) -> Result<Vec<String>> {
        let rows = sqlx::query(
            "SELECT upload_id FROM multipart_uploads WHERE created_at < datetime('now', '-' || ? || ' seconds')"
        )
        .bind(older_than_seconds as i64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|r| r.get("upload_id")).collect())
    }
}

crate::metadata::access::impl_access!(SqliteMetadata, sqlx::SqlitePool);

#[async_trait]
impl UserMetadataEngine for SqliteMetadata {
    async fn get_user(&self, access_key: &str) -> Result<Option<S3User>> {
        let row = sqlx::query_as::<_, S3User>(
            "SELECT access_key, secret_key, user_id, is_active, read_only, expires_at, last_used_at,
                    created_by, secret_changed_at, secret_changed_by, created_at FROM users WHERE access_key = ?"
        )
        .bind(access_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row)
    }

    async fn create_user(
        &self,
        access_key: &str,
        secret_key: &str,
        user_id: &str,
        read_only: bool,
        expires_at: Option<chrono::DateTime<chrono::Utc>>,
        by: Option<&str>,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO users (access_key, secret_key, user_id, read_only, expires_at, created_by)
             VALUES (?, ?, ?, ?, ?, ?)
             ON CONFLICT (access_key) DO UPDATE SET
                secret_key = excluded.secret_key,
                user_id = excluded.user_id,
                read_only = excluded.read_only,
                expires_at = excluded.expires_at,
                secret_changed_by = COALESCE(excluded.created_by, users.secret_changed_by),
                secret_changed_at = CASE WHEN excluded.created_by IS NULL
                    THEN users.secret_changed_at ELSE CURRENT_TIMESTAMP END",
        )
        .bind(access_key)
        .bind(secret_key)
        .bind(user_id)
        .bind(read_only)
        .bind(expires_at)
        .bind(by)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn list_users(&self) -> Result<Vec<crate::metadata::user::S3User>> {
        let rows = sqlx::query_as::<_, crate::metadata::user::S3User>(
            "SELECT access_key, secret_key, user_id, is_active, read_only, expires_at, last_used_at,
                    created_by, secret_changed_at, secret_changed_by, created_at FROM users",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }

    async fn set_last_used(
        &self,
        access_key: &str,
        time: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET last_used_at = ? WHERE access_key = ?")
            .bind(time)
            .bind(access_key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn disable_keys_of(&self, user_id: &str) -> Result<Vec<String>> {
        let sql = "UPDATE users SET is_active = false WHERE user_id = $1 RETURNING access_key";
        Ok(sqlx::query_scalar(sql)
            .bind(user_id)
            .fetch_all(&self.pool)
            .await?)
    }

    async fn delete_user(&self, access_key: &str) -> Result<bool> {
        let done = sqlx::query("DELETE FROM users WHERE access_key = ?")
            .bind(access_key)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    async fn set_user_active(&self, access_key: &str, is_active: bool) -> Result<bool> {
        let done = sqlx::query("UPDATE users SET is_active = ? WHERE access_key = ?")
            .bind(is_active)
            .bind(access_key)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::bucket::BucketMetadataEngine;
    use crate::metadata::user::UserMetadataEngine;

    async fn in_memory_db() -> SqliteMetadata {
        SqliteMetadata::new("sqlite::memory:").await.unwrap()
    }

    #[tokio::test]
    async fn uploads_are_listed_by_their_exact_prefix() {
        use crate::metadata::multipart::MultipartMetadataEngine;
        let db = in_memory_db().await;
        for key in ["a_b/1", "axb/1", "A_b/1", "ü/1", "100%/1", "1000/1"] {
            sqlx::query(
                "INSERT INTO multipart_uploads (upload_id, bucket, key) VALUES (?1, 'bkt', ?1)",
            )
            .bind(key)
            .execute(&db.pool)
            .await
            .unwrap();
        }
        for (prefix, expected) in [("a_b", "a_b/1"), ("100%", "100%/1"), ("ü", "ü/1")] {
            let found = db.list_multipart_uploads("bkt", prefix).await.unwrap();
            let keys: Vec<_> = found.iter().map(|u| u.key.as_str()).collect();
            assert_eq!(keys, [expected]);
        }
        assert_eq!(db.list_multipart_uploads("bkt", "").await.unwrap().len(), 6);
    }

    #[tokio::test]
    async fn a_deleted_bucket_leaves_no_settings_behind() {
        let db = in_memory_db().await;
        for bucket in ["gone", "kept"] {
            db.create_bucket(bucket, "a").await.unwrap();
            db.set_bucket_config(bucket, "cors", "x".into())
                .await
                .unwrap();
            db.set_bucket_lifecycle(bucket, "x".into()).await.unwrap();
        }
        db.delete_bucket("gone").await.unwrap();
        db.create_bucket("gone", "b").await.unwrap();
        for (bucket, expected) in [("gone", None), ("kept", Some("x"))] {
            let cors = db.get_bucket_config(bucket, "cors").await.unwrap();
            assert_eq!(cors.as_deref(), expected);
            let lifecycle = db.get_bucket_lifecycle(bucket).await.unwrap();
            assert_eq!(lifecycle.as_deref(), expected);
        }
    }

    // ── bucket ownership ──────────────────────────────────────────────────────

    #[tokio::test]
    async fn test_create_bucket_records_its_owner() {
        let db = in_memory_db().await;
        db.create_bucket("photos", "AKIAALICE").await.unwrap();
        assert_eq!(
            db.get_bucket_owner("photos").await.unwrap().as_deref(),
            Some("AKIAALICE")
        );
    }

    #[tokio::test]
    async fn a_bucket_can_be_handed_over() {
        let db = in_memory_db().await;
        db.create_bucket("photos", "alice").await.unwrap();
        db.create_bucket("other", "alice").await.unwrap();
        assert!(db.set_bucket_owner("photos", "bob").await.unwrap());
        assert!(!db.set_bucket_owner("missing", "bob").await.unwrap());
        let owner = |bucket| db.get_bucket_owner(bucket);
        assert_eq!(owner("photos").await.unwrap().as_deref(), Some("bob"));
        assert_eq!(owner("other").await.unwrap().as_deref(), Some("alice"));
    }

    #[tokio::test]
    async fn test_get_bucket_owner_of_unknown_bucket_is_none() {
        let db = in_memory_db().await;
        assert!(db.get_bucket_owner("nosuchbucket").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_list_buckets_carries_the_owner() {
        let db = in_memory_db().await;
        db.create_bucket("alpha", "AKIAALICE").await.unwrap();
        db.create_bucket("beta", "AKIABOB").await.unwrap();

        let mut buckets = db.list_buckets().await.unwrap();
        buckets.sort_by(|a, b| a.name.cmp(&b.name));
        assert_eq!(buckets[0].owner.as_deref(), Some("AKIAALICE"));
        assert_eq!(buckets[1].owner.as_deref(), Some("AKIABOB"));
    }

    #[tokio::test]
    async fn test_owner_survives_a_bucket_created_before_ownership_existed() {
        // Simulates a database written by an older build: the row is inserted
        // with no owner, exactly as the pre-migration INSERT did. Such a bucket
        // must read back as owner-less rather than failing.
        let db = in_memory_db().await;
        sqlx::query("INSERT INTO buckets (name) VALUES (?)")
            .bind("legacy")
            .execute(&db.pool)
            .await
            .unwrap();

        assert!(db.get_bucket_owner("legacy").await.unwrap().is_none());
        let buckets = db.list_buckets().await.unwrap();
        assert_eq!(buckets.len(), 1);
        assert_eq!(buckets[0].name, "legacy");
        assert!(buckets[0].owner.is_none());
    }

    #[tokio::test]
    async fn an_owner_recorded_as_a_key_becomes_the_user_of_that_key() {
        let dir = tempfile::tempdir().unwrap();
        let url = format!("sqlite://{}", dir.path().join("old.db").display());
        let old = SqliteMetadata::new(&url).await.unwrap();
        old.create_user("KEY1", "secret", "alice", false, None, None)
            .await
            .unwrap();
        sqlx::query("INSERT INTO buckets (name, owner) VALUES ('kept', 'KEY1'), ('lost', 'GONE')")
            .execute(&old.pool)
            .await
            .unwrap();
        drop(old);

        let db = SqliteMetadata::new(&url).await.unwrap();
        let owner = db.get_bucket_owner("kept").await.unwrap();
        assert_eq!(owner.as_deref(), Some("alice"));
        assert!(db.get_bucket_owner("lost").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_list_users_empty() {
        let db = in_memory_db().await;
        let users = db.list_users().await.unwrap();
        assert!(users.is_empty());
    }

    #[tokio::test]
    async fn test_list_users_returns_created_user() {
        let db = in_memory_db().await;
        db.create_user("KEY1", "secret1", "alice", false, None, None)
            .await
            .unwrap();
        db.create_user("KEY2", "secret2", "bob", false, None, None)
            .await
            .unwrap();

        let users = db.list_users().await.unwrap();
        assert_eq!(users.len(), 2);
        let keys: Vec<&str> = users.iter().map(|u| u.access_key.as_str()).collect();
        assert!(keys.contains(&"KEY1"));
        assert!(keys.contains(&"KEY2"));
    }

    #[tokio::test]
    async fn test_delete_user_removes_it() {
        let db = in_memory_db().await;
        db.create_user("KEY1", "secret", "alice", false, None, None)
            .await
            .unwrap();
        assert!(db.get_user("KEY1").await.unwrap().is_some());

        db.delete_user("KEY1").await.unwrap();
        assert!(db.get_user("KEY1").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn test_delete_nonexistent_user_is_noop() {
        let db = in_memory_db().await;
        // Should not error on missing key
        assert!(!db.delete_user("DOESNOTEXIST").await.unwrap());
        assert!(!db.set_user_active("DOESNOTEXIST", false).await.unwrap());
    }

    #[tokio::test]
    async fn test_set_user_active_disables_user() {
        let db = in_memory_db().await;
        db.create_user("KEY1", "secret", "alice", false, None, None)
            .await
            .unwrap();

        db.set_user_active("KEY1", false).await.unwrap();
        let user = db.get_user("KEY1").await.unwrap().unwrap();
        assert!(!user.is_active);
    }

    #[tokio::test]
    async fn test_set_user_active_re_enables_user() {
        let db = in_memory_db().await;
        db.create_user("KEY1", "secret", "alice", false, None, None)
            .await
            .unwrap();
        db.set_user_active("KEY1", false).await.unwrap();
        db.set_user_active("KEY1", true).await.unwrap();

        let user = db.get_user("KEY1").await.unwrap().unwrap();
        assert!(user.is_active);
    }

    #[tokio::test]
    async fn test_full_user_lifecycle() {
        let db = in_memory_db().await;

        // Create
        db.create_user("KEY1", "secret", "alice", false, None, None)
            .await
            .unwrap();
        assert_eq!(db.list_users().await.unwrap().len(), 1);

        // Disable
        db.set_user_active("KEY1", false).await.unwrap();
        assert!(!db.get_user("KEY1").await.unwrap().unwrap().is_active);

        // Re-enable
        db.set_user_active("KEY1", true).await.unwrap();
        assert!(db.get_user("KEY1").await.unwrap().unwrap().is_active);

        // Delete
        db.delete_user("KEY1").await.unwrap();
        assert!(db.list_users().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn part_checksums_are_stored_and_replaced() {
        let db = in_memory_db().await;
        let id = db
            .initiate_multipart("b", "k", None, None, None)
            .await
            .unwrap();
        for checksums in [Some(r#"{"x-amz-checksum-crc32":"DUoRhQ=="}"#), None] {
            db.save_part(
                &id,
                MultipartPart {
                    part_number: 1,
                    checksum: "etag".into(),
                    size: 11,
                    checksums: checksums.map(String::from),
                },
            )
            .await
            .unwrap();
            let upload = db.get_multipart(&id).await.unwrap().unwrap();
            assert_eq!(upload.parts.len(), 1);
            assert_eq!(upload.parts[0].checksums.as_deref(), checksums);
        }
    }
}
