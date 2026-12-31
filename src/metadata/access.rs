//! Policies of users and groups in the database.

use anyhow::Result;
use async_trait::async_trait;

#[derive(Debug, Clone, PartialEq)]
pub struct Group {
    pub name: String,
    /// JSON, as it was sent.
    pub policy: Option<String>,
    pub members: Vec<String>,
}

/// What a user can have at most. Nothing means no limit.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Limits {
    pub max_bytes: Option<u64>,
    pub max_buckets: Option<u64>,
}

/// What the buckets of a user contain.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Usage {
    pub buckets: u64,
    pub objects: u64,
    /// Including the parts of unfinished uploads.
    pub bytes: u64,
}

#[async_trait]
pub trait AccessMetadataEngine: Send + Sync {
    /// The user's own policy and those of all their groups.
    async fn policies_of(&self, user_id: &str) -> Result<Vec<String>>;
    async fn get_user_policy(&self, user_id: &str) -> Result<Option<String>>;
    /// Replaces the policy of a user, or removes it.
    async fn set_user_policy(&self, user_id: &str, policy: Option<&str>) -> Result<()>;
    async fn list_groups(&self) -> Result<Vec<Group>>;
    /// Creates a group or replaces it, including its members.
    async fn set_group(&self, group: &Group) -> Result<()>;
    /// Returns whether it was there.
    async fn delete_group(&self, name: &str) -> Result<bool>;

    async fn get_limits(&self, user_id: &str) -> Result<Limits>;
    async fn set_limits(&self, user_id: &str, limits: &Limits) -> Result<()>;
    async fn all_limits(&self) -> Result<Vec<(String, Limits)>>;
    /// The owner of a bucket and how many bytes they can store, if limited.
    async fn storage_limit(&self, bucket: &str) -> Result<Option<(String, u64)>>;
    async fn used_bytes(&self, user_id: &str) -> Result<u64>;
    /// By owner. Buckets without one come under no name.
    async fn usage(&self) -> Result<Vec<(Option<String>, Usage)>>;
}

/// Both databases understand the same statements here.
macro_rules! impl_access {
    ($engine:ty, $pool:ty) => {
        impl $engine {
            pub(super) async fn create_access_tables(pool: &$pool) -> anyhow::Result<()> {
                for sql in [
                    "CREATE TABLE IF NOT EXISTS user_policies (
                         user_id TEXT PRIMARY KEY, policy TEXT NOT NULL)",
                    "CREATE TABLE IF NOT EXISTS user_groups (
                         name TEXT PRIMARY KEY, policy TEXT)",
                    "CREATE TABLE IF NOT EXISTS group_members (
                         user_id TEXT NOT NULL, group_name TEXT NOT NULL,
                         PRIMARY KEY (user_id, group_name))",
                    "CREATE TABLE IF NOT EXISTS user_limits (
                         user_id TEXT PRIMARY KEY, max_bytes BIGINT, max_buckets BIGINT)",
                    // To add up sizes without reading the objects.
                    "CREATE INDEX IF NOT EXISTS objects_size ON objects (bucket, size)",
                ] {
                    sqlx::query(sql).execute(pool).await?;
                }
                Ok(())
            }
        }

        #[async_trait::async_trait]
        impl crate::metadata::access::AccessMetadataEngine for $engine {
            async fn policies_of(&self, user_id: &str) -> anyhow::Result<Vec<String>> {
                Ok(sqlx::query_scalar(
                    "SELECT policy FROM user_policies WHERE user_id = $1
                     UNION ALL
                     SELECT g.policy FROM user_groups g
                     JOIN group_members m ON m.group_name = g.name
                     WHERE m.user_id = $1 AND g.policy IS NOT NULL",
                )
                .bind(user_id)
                .fetch_all(&self.pool)
                .await?)
            }

            async fn get_user_policy(&self, user_id: &str) -> anyhow::Result<Option<String>> {
                let sql = "SELECT policy FROM user_policies WHERE user_id = $1";
                Ok(sqlx::query_scalar(sql)
                    .bind(user_id)
                    .fetch_optional(&self.pool)
                    .await?)
            }

            async fn set_user_policy(
                &self,
                user_id: &str,
                policy: Option<&str>,
            ) -> anyhow::Result<()> {
                let query = match policy {
                    Some(policy) => sqlx::query(
                        "INSERT INTO user_policies (user_id, policy) VALUES ($1, $2)
                         ON CONFLICT (user_id) DO UPDATE SET policy = excluded.policy",
                    )
                    .bind(user_id)
                    .bind(policy),
                    None => {
                        sqlx::query("DELETE FROM user_policies WHERE user_id = $1").bind(user_id)
                    }
                };
                query.execute(&self.pool).await?;
                Ok(())
            }

            async fn list_groups(&self) -> anyhow::Result<Vec<crate::metadata::access::Group>> {
                let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
                    "SELECT g.name, g.policy, m.user_id FROM user_groups g
                     LEFT JOIN group_members m ON m.group_name = g.name
                     ORDER BY g.name, m.user_id",
                )
                .fetch_all(&self.pool)
                .await?;
                let mut groups: Vec<crate::metadata::access::Group> = Vec::new();
                for (name, policy, member) in rows {
                    if groups.last().is_none_or(|group| group.name != name) {
                        groups.push(crate::metadata::access::Group {
                            name,
                            policy,
                            members: Vec::new(),
                        });
                    }
                    if let Some(group) = groups.last_mut() {
                        group.members.extend(member);
                    }
                }
                Ok(groups)
            }

            async fn set_group(
                &self,
                group: &crate::metadata::access::Group,
            ) -> anyhow::Result<()> {
                let mut tx = self.pool.begin().await?;
                sqlx::query(
                    "INSERT INTO user_groups (name, policy) VALUES ($1, $2)
                     ON CONFLICT (name) DO UPDATE SET policy = excluded.policy",
                )
                .bind(&group.name)
                .bind(&group.policy)
                .execute(&mut *tx)
                .await?;
                sqlx::query("DELETE FROM group_members WHERE group_name = $1")
                    .bind(&group.name)
                    .execute(&mut *tx)
                    .await?;
                for member in &group.members {
                    sqlx::query(
                        "INSERT INTO group_members (user_id, group_name) VALUES ($1, $2)
                         ON CONFLICT DO NOTHING",
                    )
                    .bind(member)
                    .bind(&group.name)
                    .execute(&mut *tx)
                    .await?;
                }
                Ok(tx.commit().await?)
            }

            async fn delete_group(&self, name: &str) -> anyhow::Result<bool> {
                let mut tx = self.pool.begin().await?;
                sqlx::query("DELETE FROM group_members WHERE group_name = $1")
                    .bind(name)
                    .execute(&mut *tx)
                    .await?;
                let deleted = sqlx::query("DELETE FROM user_groups WHERE name = $1")
                    .bind(name)
                    .execute(&mut *tx)
                    .await?;
                tx.commit().await?;
                Ok(deleted.rows_affected() > 0)
            }

            async fn get_limits(
                &self,
                user_id: &str,
            ) -> anyhow::Result<crate::metadata::access::Limits> {
                let sql = "SELECT max_bytes, max_buckets FROM user_limits WHERE user_id = $1";
                let row: Option<(Option<i64>, Option<i64>)> = sqlx::query_as(sql)
                    .bind(user_id)
                    .fetch_optional(&self.pool)
                    .await?;
                let (max_bytes, max_buckets) = row.unwrap_or_default();
                Ok(crate::metadata::access::Limits {
                    max_bytes: max_bytes.map(|n| n as u64),
                    max_buckets: max_buckets.map(|n| n as u64),
                })
            }

            async fn set_limits(
                &self,
                user_id: &str,
                limits: &crate::metadata::access::Limits,
            ) -> anyhow::Result<()> {
                let number = |n: Option<u64>| n.map(i64::try_from).transpose();
                sqlx::query(
                    "INSERT INTO user_limits (user_id, max_bytes, max_buckets)
                     VALUES ($1, $2, $3)
                     ON CONFLICT (user_id) DO UPDATE SET
                         max_bytes = excluded.max_bytes, max_buckets = excluded.max_buckets",
                )
                .bind(user_id)
                .bind(number(limits.max_bytes)?)
                .bind(number(limits.max_buckets)?)
                .execute(&self.pool)
                .await?;
                Ok(())
            }

            async fn all_limits(
                &self,
            ) -> anyhow::Result<Vec<(String, crate::metadata::access::Limits)>> {
                let sql = "SELECT user_id, max_bytes, max_buckets FROM user_limits";
                let rows: Vec<(String, Option<i64>, Option<i64>)> =
                    sqlx::query_as(sql).fetch_all(&self.pool).await?;
                let limits = rows.into_iter().map(|(user_id, max_bytes, max_buckets)| {
                    let limits = crate::metadata::access::Limits {
                        max_bytes: max_bytes.map(|n| n as u64),
                        max_buckets: max_buckets.map(|n| n as u64),
                    };
                    (user_id, limits)
                });
                Ok(limits.collect())
            }

            async fn storage_limit(&self, bucket: &str) -> anyhow::Result<Option<(String, u64)>> {
                let row: Option<(String, i64)> = sqlx::query_as(
                    "SELECT l.user_id, l.max_bytes FROM buckets b
                     JOIN user_limits l ON l.user_id = b.owner_id
                     WHERE b.name = $1 AND l.max_bytes IS NOT NULL",
                )
                .bind(bucket)
                .fetch_optional(&self.pool)
                .await?;
                Ok(row.map(|(owner, max)| (owner, max as u64)))
            }

            async fn used_bytes(&self, user_id: &str) -> anyhow::Result<u64> {
                let used: i64 = sqlx::query_scalar(
                    "SELECT CAST(
                         COALESCE((SELECT SUM(o.size) FROM buckets b
                             JOIN objects o ON o.bucket = b.name
                             WHERE b.owner_id = $1), 0)
                         + COALESCE((SELECT SUM(p.size) FROM buckets b
                             JOIN multipart_uploads u ON u.bucket = b.name
                             JOIN multipart_parts p ON p.upload_id = u.upload_id
                             WHERE b.owner_id = $1), 0)
                     AS BIGINT)",
                )
                .bind(user_id)
                .fetch_one(&self.pool)
                .await?;
                Ok(used as u64)
            }

            async fn usage(
                &self,
            ) -> anyhow::Result<Vec<(Option<String>, crate::metadata::access::Usage)>> {
                let rows: Vec<(Option<String>, i64, i64, i64)> = sqlx::query_as(
                    "SELECT owner_id, CAST(SUM(buckets) AS BIGINT),
                         CAST(SUM(objects) AS BIGINT), CAST(SUM(bytes) AS BIGINT)
                     FROM (
                         SELECT owner_id, 1 AS buckets, 0 AS objects, 0 AS bytes FROM buckets
                         UNION ALL
                         SELECT b.owner_id, 0, COUNT(*), SUM(o.size) FROM buckets b
                         JOIN objects o ON o.bucket = b.name GROUP BY b.owner_id
                         UNION ALL
                         SELECT b.owner_id, 0, 0, SUM(p.size) FROM buckets b
                         JOIN multipart_uploads u ON u.bucket = b.name
                         JOIN multipart_parts p ON p.upload_id = u.upload_id
                         GROUP BY b.owner_id
                     ) AS parts GROUP BY owner_id",
                )
                .fetch_all(&self.pool)
                .await?;
                let usage = rows.into_iter().map(|(owner, buckets, objects, bytes)| {
                    let usage = crate::metadata::access::Usage {
                        buckets: buckets as u64,
                        objects: objects as u64,
                        bytes: bytes as u64,
                    };
                    (owner, usage)
                });
                Ok(usage.collect())
            }
        }
    };
}
pub(super) use impl_access;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SqliteMetadata;

    #[tokio::test]
    async fn a_user_has_their_own_policy_and_those_of_their_groups() {
        let db = SqliteMetadata::new("sqlite::memory:").await.unwrap();
        let mut group = Group {
            name: "staff".into(),
            policy: Some("G".into()),
            members: vec!["alice".into(), "bob".into()],
        };
        db.set_group(&group).await.unwrap();
        db.set_user_policy("alice", Some("old")).await.unwrap();
        db.set_user_policy("alice", Some("A")).await.unwrap();
        assert_eq!(db.policies_of("alice").await.unwrap(), ["A", "G"]);
        assert_eq!(db.policies_of("bob").await.unwrap(), ["G"]);
        assert_eq!(db.list_groups().await.unwrap(), [group.clone()]);

        group.members = vec!["alice".into()];
        db.set_group(&group).await.unwrap();
        assert!(db.policies_of("bob").await.unwrap().is_empty());
        db.set_user_policy("alice", None).await.unwrap();
        assert!(db.get_user_policy("alice").await.unwrap().is_none());
        assert!(db.delete_group("staff").await.unwrap());
        assert!(!db.delete_group("staff").await.unwrap());
        assert!(db.policies_of("alice").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn usage_is_added_up_by_owner() {
        use crate::metadata::{BucketMetadataEngine, MultipartMetadataEngine, MultipartPart};
        let db = SqliteMetadata::new("sqlite::memory:").await.unwrap();
        for (bucket, owner) in [("a1", "alice"), ("a2", "alice"), ("b1", "bob")] {
            db.create_bucket(bucket, owner).await.unwrap();
        }
        for (bucket, key, size) in [
            ("a1", "x", 10),
            ("a2", "x", 5),
            ("a2", "x", 7),
            ("b1", "x", 9),
        ] {
            let object = crate::S3ObjectMetadata {
                bucket: bucket.into(),
                key: key.into(),
                size,
                content_type: String::new(),
                checksum: String::new(),
                metadata: None,
                storage_class: None,
                created_at: chrono::Utc::now(),
            };
            db.save_object(object).await.unwrap();
        }
        let id = db.initiate_multipart("a1", "y", None, None, None).await;
        let part = MultipartPart {
            part_number: 1,
            checksum: String::new(),
            size: 100,
            checksums: None,
        };
        db.save_part(&id.unwrap(), part).await.unwrap();

        assert_eq!(db.used_bytes("alice").await.unwrap(), 117);
        assert_eq!(db.used_bytes("nobody").await.unwrap(), 0);
        let usage = db.usage().await.unwrap();
        let of = |name: &str| usage.iter().find(|(o, _)| o.as_deref() == Some(name));
        let alice = Usage {
            buckets: 2,
            objects: 2,
            bytes: 117,
        };
        assert_eq!(of("alice").unwrap().1, alice);
        assert_eq!(of("bob").unwrap().1.bytes, 9);

        assert_eq!(db.storage_limit("a1").await.unwrap(), None);
        let limits = Limits {
            max_bytes: Some(200),
            max_buckets: None,
        };
        db.set_limits("alice", &limits).await.unwrap();
        assert_eq!(db.get_limits("alice").await.unwrap(), limits);
        let limit = db.storage_limit("a1").await.unwrap();
        assert_eq!(limit, Some(("alice".to_string(), 200)));
        assert_eq!(db.storage_limit("b1").await.unwrap(), None);
        db.set_limits("alice", &Limits::default()).await.unwrap();
        assert_eq!(db.storage_limit("a1").await.unwrap(), None);
    }
}
