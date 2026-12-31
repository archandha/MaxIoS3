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
}
