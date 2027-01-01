//! PostgreSQL implementation of the metadata engines for the MaxIOs3 server.
//! This file contains the `PostgresMetadata` struct, which implements the
//! `BucketMetadataEngine`, `MultipartMetadataEngine`, and `UserMetadataEngine` traits.
//! It is functionally equivalent to `SqliteMetadata` but targets PostgreSQL,
//! enabling concurrent writes and multi-node deployments.

use crate::metadata::bucket::{BucketMetadataEngine, S3BucketMetadata, S3ObjectMetadata};
use crate::metadata::multipart::{MultipartMetadataEngine, MultipartPart, MultipartUpload};
use crate::metadata::user::{S3User, UserMetadataEngine};
use anyhow::Result;
use async_trait::async_trait;
use sqlx::{postgres::PgConnectOptions, PgPool, Row};
use std::str::FromStr;

// The shared structs use u32/u64, which have no native unsigned types in PostgreSQL.
// We cannot add manual FromRow<PgRow> impls because the derive macro generates a
// conflicting generic impl. Instead, we decode using sqlx::query() and construct
// structs manually wherever u32/u64 fields require an i32/i64 → cast.

pub struct PostgresMetadata {
    pool: PgPool,
}

impl PostgresMetadata {
    pub async fn new(database_url: &str) -> Result<Self> {
        let options = PgConnectOptions::from_str(database_url)?;
        let pool = PgPool::connect_with(options).await?;

        // Create tables if they don't exist
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS buckets (
                name TEXT PRIMARY KEY,
                owner TEXT,
                owner_id TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        // Databases created before ownership was recorded have no owner column.
        // CREATE TABLE IF NOT EXISTS leaves an existing table untouched, so the
        // column has to be added separately or every read of it would fail.
        sqlx::query("ALTER TABLE buckets ADD COLUMN IF NOT EXISTS owner TEXT")
            .execute(&pool)
            .await?;
        sqlx::query("ALTER TABLE buckets ADD COLUMN IF NOT EXISTS owner_id TEXT")
            .execute(&pool)
            .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS objects (
                bucket TEXT NOT NULL,
                key TEXT NOT NULL,
                size BIGINT NOT NULL,
                content_type TEXT NOT NULL,
                checksum TEXT NOT NULL,
                metadata TEXT,
                storage_class TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY (bucket, key)
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS multipart_uploads (
                upload_id TEXT PRIMARY KEY,
                bucket TEXT NOT NULL,
                key TEXT NOT NULL,
                metadata TEXT,
                content_type TEXT,
                storage_class TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS multipart_parts (
                upload_id TEXT NOT NULL,
                part_number INTEGER NOT NULL,
                size BIGINT NOT NULL,
                checksum TEXT NOT NULL,
                checksums TEXT,
                PRIMARY KEY (upload_id, part_number)
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query("ALTER TABLE multipart_parts ADD COLUMN IF NOT EXISTS checksums TEXT")
            .execute(&pool)
            .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS users (
                access_key TEXT PRIMARY KEY,
                secret_key TEXT NOT NULL,
                user_id TEXT NOT NULL,
                is_active BOOLEAN DEFAULT true,
                read_only BOOLEAN NOT NULL DEFAULT false,
                expires_at TIMESTAMPTZ,
                last_used_at TIMESTAMPTZ,
                created_by TEXT,
                secret_changed_at TIMESTAMPTZ,
                secret_changed_by TEXT,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS read_only BOOLEAN NOT NULL DEFAULT false",
        )
        .execute(&pool)
        .await?;

        for column in [
            "expires_at TIMESTAMPTZ",
            "last_used_at TIMESTAMPTZ",
            "created_by TEXT",
            "secret_changed_at TIMESTAMPTZ",
            "secret_changed_by TEXT",
        ] {
            let sql = format!("ALTER TABLE users ADD COLUMN IF NOT EXISTS {column}");
            sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&pool).await?;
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
                policy TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_lifecycle (
                bucket TEXT PRIMARY KEY,
                lifecycle TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_versioning (
                bucket TEXT PRIMARY KEY,
                status TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
            )",
        )
        .execute(&pool)
        .await?;

        sqlx::query(
            "CREATE TABLE IF NOT EXISTS bucket_object_lock (
                bucket TEXT PRIMARY KEY,
                config TEXT NOT NULL,
                created_at TIMESTAMPTZ DEFAULT CURRENT_TIMESTAMP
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
impl BucketMetadataEngine for PostgresMetadata {
    async fn create_bucket(&self, name: &str, owner: &str) -> Result<()> {
        sqlx::query("INSERT INTO buckets (name, owner_id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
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
            "DELETE FROM buckets WHERE name = $1",
            "DELETE FROM objects WHERE bucket = $1",
            "DELETE FROM bucket_policies WHERE bucket = $1",
            "DELETE FROM bucket_lifecycle WHERE bucket = $1",
            "DELETE FROM bucket_versioning WHERE bucket = $1",
            "DELETE FROM bucket_object_lock WHERE bucket = $1",
            "DELETE FROM bucket_configs WHERE bucket = $1",
        ] {
            sqlx::query(query).bind(name).execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    async fn list_buckets(&self) -> Result<Vec<S3BucketMetadata>> {
        let rows = sqlx::query("SELECT name, owner_id AS owner, created_at FROM buckets")
            .fetch_all(&self.pool)
            .await?;
        rows.into_iter()
            .map(|r| {
                Ok(S3BucketMetadata {
                    name: r.try_get("name")?,
                    owner: r.try_get("owner")?,
                    created_at: r.try_get("created_at")?,
                })
            })
            .collect::<Result<Vec<_>, sqlx::Error>>()
            .map_err(Into::into)
    }

    async fn set_bucket_owner(&self, bucket: &str, owner: &str) -> Result<bool> {
        let done = sqlx::query("UPDATE buckets SET owner_id = $1 WHERE name = $2")
            .bind(owner)
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    async fn get_bucket_owner(&self, bucket: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT owner_id FROM buckets WHERE name = $1")
            .bind(bucket)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.and_then(|r| r.get::<Option<String>, _>("owner_id")))
    }

    async fn bucket_exists(&self, name: &str) -> Result<bool> {
        let row = sqlx::query("SELECT name FROM buckets WHERE name = $1")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?;
        Ok(row.is_some())
    }

    async fn save_object(&self, meta: S3ObjectMetadata) -> Result<()> {
        sqlx::query(
            "INSERT INTO objects (bucket, key, size, content_type, checksum, metadata, storage_class)
             VALUES ($1, $2, $3, $4, $5, $6, $7)
             ON CONFLICT (bucket, key) DO UPDATE SET
                size = EXCLUDED.size,
                content_type = EXCLUDED.content_type,
                checksum = EXCLUDED.checksum,
                metadata = EXCLUDED.metadata,
                storage_class = EXCLUDED.storage_class,
                created_at = CURRENT_TIMESTAMP"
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
        let row = sqlx::query(
            "SELECT bucket, key, size, content_type, checksum, metadata, storage_class, created_at
             FROM objects WHERE bucket = $1 AND key = $2",
        )
        .bind(bucket)
        .bind(key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| S3ObjectMetadata {
            bucket: r.get("bucket"),
            key: r.get("key"),
            size: r.get::<i64, _>("size") as u64,
            content_type: r.get("content_type"),
            checksum: r.get("checksum"),
            metadata: r.get("metadata"),
            storage_class: r.get("storage_class"),
            created_at: r.get("created_at"),
        }))
    }

    async fn list_objects(&self, bucket: &str) -> Result<Vec<S3ObjectMetadata>> {
        let rows = sqlx::query(
            "SELECT bucket, key, size, content_type, checksum, metadata, storage_class, created_at
             FROM objects WHERE bucket = $1",
        )
        .bind(bucket)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| S3ObjectMetadata {
                bucket: r.get("bucket"),
                key: r.get("key"),
                size: r.get::<i64, _>("size") as u64,
                content_type: r.get("content_type"),
                checksum: r.get("checksum"),
                metadata: r.get("metadata"),
                storage_class: r.get("storage_class"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn delete_object(&self, bucket: &str, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM objects WHERE bucket = $1 AND key = $2")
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
            sqlx::query_as("SELECT policy FROM bucket_policies WHERE bucket = $1")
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
        sqlx::query(
            "INSERT INTO bucket_policies (bucket, policy) VALUES ($1, $2)
             ON CONFLICT (bucket) DO UPDATE SET policy = EXCLUDED.policy",
        )
        .bind(bucket)
        .bind(policy_json)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_bucket_policy(&self, bucket: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_policies WHERE bucket = $1")
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_lifecycle(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT lifecycle FROM bucket_lifecycle WHERE bucket = $1")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(xml,)| xml))
    }

    async fn set_bucket_lifecycle(&self, bucket: &str, lifecycle_xml: String) -> Result<()> {
        sqlx::query(
            "INSERT INTO bucket_lifecycle (bucket, lifecycle) VALUES ($1, $2)
             ON CONFLICT (bucket) DO UPDATE SET lifecycle = EXCLUDED.lifecycle",
        )
        .bind(bucket)
        .bind(lifecycle_xml)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_bucket_lifecycle(&self, bucket: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_lifecycle WHERE bucket = $1")
            .bind(bucket)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    async fn get_bucket_versioning(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT status FROM bucket_versioning WHERE bucket = $1")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(s,)| s))
    }

    async fn set_bucket_versioning(&self, bucket: &str, status: &str) -> Result<()> {
        sqlx::query(
            "INSERT INTO bucket_versioning (bucket, status) VALUES ($1, $2)
             ON CONFLICT (bucket) DO UPDATE SET status = EXCLUDED.status",
        )
        .bind(bucket)
        .bind(status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_object_lock_config(&self, bucket: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT config FROM bucket_object_lock WHERE bucket = $1")
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(c,)| c))
    }

    async fn set_object_lock_config(&self, bucket: &str, config_xml: String) -> Result<()> {
        sqlx::query(
            "INSERT INTO bucket_object_lock (bucket, config) VALUES ($1, $2)
             ON CONFLICT (bucket) DO UPDATE SET config = EXCLUDED.config",
        )
        .bind(bucket)
        .bind(config_xml)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_bucket_config(&self, bucket: &str, config_type: &str) -> Result<Option<String>> {
        let row: Option<(String,)> =
            sqlx::query_as("SELECT xml FROM bucket_configs WHERE bucket = $1 AND config_type = $2")
                .bind(bucket)
                .bind(config_type)
                .fetch_optional(&self.pool)
                .await?;
        Ok(row.map(|(x,)| x))
    }

    async fn set_bucket_config(&self, bucket: &str, config_type: &str, xml: String) -> Result<()> {
        sqlx::query(
            "INSERT INTO bucket_configs (bucket, config_type, xml) VALUES ($1, $2, $3)
             ON CONFLICT (bucket, config_type) DO UPDATE SET xml = EXCLUDED.xml",
        )
        .bind(bucket)
        .bind(config_type)
        .bind(xml)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn delete_bucket_config(&self, bucket: &str, config_type: &str) -> Result<()> {
        sqlx::query("DELETE FROM bucket_configs WHERE bucket = $1 AND config_type = $2")
            .bind(bucket)
            .bind(config_type)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl MultipartMetadataEngine for PostgresMetadata {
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
            "INSERT INTO multipart_uploads (upload_id, bucket, key, metadata, content_type, storage_class)
             VALUES ($1, $2, $3, $4, $5, $6)"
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
            "INSERT INTO multipart_parts (upload_id, part_number, size, checksum, checksums)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (upload_id, part_number) DO UPDATE SET
                size = EXCLUDED.size,
                checksum = EXCLUDED.checksum,
                checksums = EXCLUDED.checksums",
        )
        .bind(upload_id)
        .bind(part.part_number as i32)
        .bind(part.size as i64)
        .bind(&part.checksum)
        .bind(&part.checksums)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    async fn get_multipart(&self, upload_id: &str) -> Result<Option<MultipartUpload>> {
        let upload_row = sqlx::query(
            "SELECT upload_id, bucket, key, metadata, content_type, storage_class
             FROM multipart_uploads WHERE upload_id = $1",
        )
        .bind(upload_id)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(row) = upload_row {
            let part_rows = sqlx::query(
                "SELECT part_number, checksum, size, checksums FROM multipart_parts WHERE upload_id = $1",
            )
            .bind(upload_id)
            .fetch_all(&self.pool)
            .await?;
            let parts: Vec<MultipartPart> = part_rows
                .into_iter()
                .map(|r| MultipartPart {
                    part_number: r.get::<i32, _>("part_number") as u32,
                    checksum: r.get("checksum"),
                    size: r.get::<i64, _>("size") as u64,
                    checksums: r.get("checksums"),
                })
                .collect();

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
        sqlx::query("DELETE FROM multipart_parts WHERE upload_id = $1")
            .bind(upload_id)
            .execute(&self.pool)
            .await?;
        sqlx::query("DELETE FROM multipart_uploads WHERE upload_id = $1")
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
        let rows = sqlx::query(
            "SELECT upload_id, bucket, key, storage_class, created_at
             FROM multipart_uploads WHERE bucket = $1 AND starts_with(key, $2)",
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
            "SELECT upload_id FROM multipart_uploads
             WHERE created_at < NOW() - MAKE_INTERVAL(secs => $1)",
        )
        .bind(older_than_seconds as f64)
        .fetch_all(&self.pool)
        .await?;

        Ok(rows.into_iter().map(|r| r.get("upload_id")).collect())
    }
}

crate::metadata::access::impl_access!(PostgresMetadata, sqlx::PgPool);

#[async_trait]
impl UserMetadataEngine for PostgresMetadata {
    async fn get_user(&self, access_key: &str) -> Result<Option<S3User>> {
        let row = sqlx::query(
            "SELECT access_key, secret_key, user_id, is_active, read_only, expires_at, last_used_at,
                    created_by, secret_changed_at, secret_changed_by, created_at
             FROM users WHERE access_key = $1",
        )
        .bind(access_key)
        .fetch_optional(&self.pool)
        .await?;
        Ok(row.map(|r| S3User {
            access_key: r.get("access_key"),
            secret_key: r.get("secret_key"),
            user_id: r.get("user_id"),
            is_active: r.get("is_active"),
            read_only: r.get("read_only"),
            expires_at: r.get("expires_at"),
            last_used_at: r.get("last_used_at"),
            created_by: r.get("created_by"),
            secret_changed_at: r.get("secret_changed_at"),
            secret_changed_by: r.get("secret_changed_by"),
            created_at: r.get("created_at"),
        }))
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
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (access_key) DO UPDATE SET
                secret_key = EXCLUDED.secret_key,
                user_id = EXCLUDED.user_id,
                read_only = EXCLUDED.read_only,
                expires_at = EXCLUDED.expires_at,
                secret_changed_by = COALESCE(EXCLUDED.created_by, users.secret_changed_by),
                secret_changed_at = CASE WHEN EXCLUDED.created_by IS NULL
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
        let rows = sqlx::query(
            "SELECT access_key, secret_key, user_id, is_active, read_only, expires_at, last_used_at,
                    created_by, secret_changed_at, secret_changed_by, created_at FROM users",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|r| crate::metadata::user::S3User {
                access_key: r.get("access_key"),
                secret_key: r.get("secret_key"),
                user_id: r.get("user_id"),
                is_active: r.get("is_active"),
                read_only: r.get("read_only"),
                expires_at: r.get("expires_at"),
                last_used_at: r.get("last_used_at"),
                created_by: r.get("created_by"),
                secret_changed_at: r.get("secret_changed_at"),
                secret_changed_by: r.get("secret_changed_by"),
                created_at: r.get("created_at"),
            })
            .collect())
    }

    async fn set_last_used(
        &self,
        access_key: &str,
        time: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        sqlx::query("UPDATE users SET last_used_at = $1 WHERE access_key = $2")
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
        let done = sqlx::query("DELETE FROM users WHERE access_key = $1")
            .bind(access_key)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }

    async fn set_user_active(&self, access_key: &str, is_active: bool) -> Result<bool> {
        let done = sqlx::query("UPDATE users SET is_active = $1 WHERE access_key = $2")
            .bind(is_active)
            .bind(access_key)
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected() > 0)
    }
}
